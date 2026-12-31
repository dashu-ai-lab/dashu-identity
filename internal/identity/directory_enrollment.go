package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDTA-03／设计 D5 承接回调核验后的首次入驻判定。
// 外部身份四元组只作来源键，权威目录成员键才是并发串行与主体复用坐标。
// connection_id 只作外部连接路由配置引用，不参与内部主体唯一性判定。
// 判定输入来自可信装配与目录权威，不接受请求头、正文自报的租户或成员键。
// 禁止按姓名、邮箱、手机号匹配，也不开放多目录自动归并与别名映射。
// 目录不可核验、成员停用、身份冲突或提交未知一律失败关闭且不发兑换码。
// 进程内串行只作短窗围栏，跨副本权威仍由 EnrollmentStore 的事务保证。
// 本文件不注册候选路由、不生成客户端，也不把静态判定写成联签或放行。
// 已绑定且员工有效时沿用原 employee_id，不改写历史绑定或复活停用主体。
// 有效但未绑定时按成员键复用内部主体，确认是新员工才原子建立主体。
// 只有主体与绑定均已持久生效且当前准入复核通过才允许继续发码。
// 权威事实状态、核验窗口与来源修订共同构成当前有效成员的判定口径。
// 目录不可用、成员停用、身份冲突与提交未知分别映射到正式错误码。
// 领域层不持有数据库句柄，也不从请求参数恢复作用域或主体标识。

// 权威目录事实状态按登记枚举表达；布尔值不用于表达「不可核验」。
type DirectoryFactState string

// 长度上限与目录事实状态集中登记，避免业务数字散落在判定分支。
// 成员键上限与身份库目录锚点字段口径一致，命名空间走可信标识集合。
// 状态值只作枚举判定，不把空值或未知值静默归入当前有效。
const (
	MaxDirectoryNamespaceLength = 256
	MaxDirectoryMemberKeyLength = 512

	DirectoryFactCurrent     DirectoryFactState = "CURRENT"
	DirectoryFactUnavailable DirectoryFactState = "UNAVAILABLE"
	DirectoryFactDisabled    DirectoryFactState = "DISABLED"
	DirectoryFactConflict    DirectoryFactState = "CONFLICT"
)

// EnrollmentScope 由可信连接配置与服务端核验后的提供方事实组成。
// DirectoryNamespace 是同租户唯一权威目录命名空间，不按多目录归并。
type EnrollmentScope struct {
	Environment, Tenant, ConnectionID, DirectoryNamespace string
	Subject                                               SubjectKey
}

// DirectoryMemberFact 只保存权威目录稳定引用与当前有效状态，不存目录正文。
// 不含姓名、邮箱、手机号等可用于兜底匹配的资料字段。
type DirectoryMemberFact struct {
	State          DirectoryFactState
	Namespace      string
	MemberKey      string
	VerifiedUntil  time.Time
	SourceRevision int64
}

// EnrollmentOutcome 是原子建档的持久结果；Reused 表示沿用既有主体。
type EnrollmentOutcome struct {
	EmployeeID string
	BindingID  string
	Reused     bool
}

// DirectoryMemberAuthority 在线核验同租户权威目录的当前有效成员事实。
// 权威不可用时返回错误，不得返回可放行的推定事实。
// 核验结果只作本次准入使用，不缓存正向许可或跨租户复用。
type DirectoryMemberAuthority interface {
	ResolveDirectoryMember(context.Context, EnrollmentScope) (DirectoryMemberFact, error)
}

// EnrollmentStore 必须按权威成员键串行，在同一事务内复用或原子建档主体与绑定。
// 提交结果未知须返回带码错误，不得返回可用于发码的部分完成事实。
type EnrollmentStore interface {
	AtomicallyEnroll(context.Context, EnrollmentScope, DirectoryMemberFact) (EnrollmentOutcome, error)
}

// FirstEnrollment 是首次入驻协调器，缺任一权威即失败关闭。
// fences 按成员键做进程内短窗串行，不替代跨副本的事务唯一约束。
// Now 注入时钟只用于核验窗口判定，不参与主体或绑定标识派生。
type FirstEnrollment struct {
	Authority DirectoryMemberAuthority
	Store     EnrollmentStore
	Now       func() time.Time
	mu        sync.Mutex
	fences    map[string]*sync.Mutex
}

// ValidateEnrollmentScope 校验可信作用域与四元组来源键，返回已登记码。
// 连接与环境只作可信作用域断言，不构成员工主体键。
func ValidateEnrollmentScope(scope EnrollmentScope) int {
	// 作用域校验先于目录核验，非法输入不消耗权威资源。
	// 环境、租户、连接与目录命名空间必须来自可信标识集合。
	if !identifier.MatchString(scope.Environment) || !identifier.MatchString(scope.Tenant) ||
		!identifier.MatchString(scope.ConnectionID) || !identifier.MatchString(scope.DirectoryNamespace) {
		return specconst.CodeInvalidParameter
	}
	// 四元组由服务端核验的提供方事实构成，不接受缺项或越界值。
	if !scope.Subject.Valid() {
		return specconst.CodeInvalidParameter
	}
	return specconst.CodeSuccess
}

// ValidateDirectoryFact 校验目录事实的当前有效性与命名空间归属。
// 命名空间不一致按身份冲突拒绝，不自动归并第二个目录。
func ValidateDirectoryFact(scope EnrollmentScope, fact DirectoryMemberFact, now time.Time) int {
	// 状态未知或权威不可用一律失败关闭，不用布尔推定成员正常。
	switch fact.State {
	case DirectoryFactCurrent:
	case DirectoryFactUnavailable:
		return specconst.CodeAuthorizationDown
	case DirectoryFactDisabled:
		return specconst.CodeForbidden
	case DirectoryFactConflict:
		return specconst.CodeStateConflict
	default:
		return specconst.CodeAuthorizationDown
	}
	// 命名空间必须与可信连接登记的单一权威目录一致。
	if fact.Namespace != scope.DirectoryNamespace || !identifier.MatchString(fact.Namespace) {
		return specconst.CodeStateConflict
	}
	// 成员键是不透明稳定引用，只校验长度、字符集与空白边界。
	if !validDirectoryMemberKey(fact.MemberKey) || fact.SourceRevision < 1 {
		return specconst.CodeInvalidParameter
	}
	// 来源修订为零不构成有效权威事实，不得用到达时间替代。
	// 核验窗口过期即不可核验，按依赖不可用失败关闭而非参数错误。
	if !fact.VerifiedUntil.After(now) {
		return specconst.CodeAuthorizationDown
	}
	return specconst.CodeSuccess
}

// validDirectoryMemberKey 拒绝控制字符与首尾空白，不解释键内语义。
func validDirectoryMemberKey(key string) bool {
	// 长度与 UTF-8 先行，避免对超长或不完整字节做字符遍历。
	if len(key) == 0 || len(key) > MaxDirectoryMemberKeyLength || !utf8.ValidString(key) ||
		strings.TrimSpace(key) != key {
		return false
	}
	// 控制字符不允许进入稳定引用，也不按姓名格式推断成员身份。
	return !strings.ContainsFunc(key, unicode.IsControl)
}

// SerializationKey 给出权威成员键的串行坐标摘要。
// 该坐标不含 connection_id 与来源四元组，保证同成员键跨应用只建一个主体。
// 摘要只作坐标比较，不作为员工标识、审计证据或对外可展示值。
// 环境与租户进入坐标，避免跨环境或跨租户同键共用一个围栏。
func SerializationKey(scope EnrollmentScope, fact DirectoryMemberFact) string {
	// 逐项写入以零字节分隔，避免拼接歧义导致不同键同坐标。
	h := sha256.New()
	for _, part := range []string{scope.Environment, scope.Tenant,
		scope.DirectoryNamespace, fact.Namespace, fact.MemberKey} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// enrollmentFence 返回同一成员键的进程内串行锁；首次访问原子登记。
func (e *FirstEnrollment) enrollmentFence(key string) *sync.Mutex {
	// 登记表本身加锁，防止并发首次访问创建两把锁。
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fences == nil {
		e.fences = make(map[string]*sync.Mutex)
	}
	if e.fences[key] == nil {
		e.fences[key] = &sync.Mutex{}
	}
	return e.fences[key]
}

// Admit 完成目录核验、成员键串行与原子建档，返回持久结果与已登记码。
// 任一失败都返回空结果，调用方据此不得进入兑换码或会话签发。
func (e *FirstEnrollment) Admit(ctx context.Context, scope EnrollmentScope) (EnrollmentOutcome, int) {
	var empty EnrollmentOutcome
	// 权威缺失时失败关闭，不回落到未映射即拒绝的试点基线。
	if e == nil || e.Authority == nil || e.Store == nil {
		return empty, specconst.CodeAuthorizationDown
	}
	// 作用域先校验，非法来源键不触发目录权威调用。
	if code := ValidateEnrollmentScope(scope); code != specconst.CodeSuccess {
		return empty, code
	}
	// 目录在线核验失败不推定成员正常，也不重试换目录。
	fact, err := e.Authority.ResolveDirectoryMember(ctx, scope)
	if err != nil {
		return empty, specconst.CodeAuthorizationDown
	}
	return e.AdmitFact(ctx, scope, fact)
}

// AdmitFact 对已核验的目录事实执行作用域校验、成员键串行与原子建档。
// 复核坐标与有效期后才调用存储，失败时不返回任何可发码的事实。
// 已核验事实不得跨调用复用，窗口过期时仍按依赖不可用失败关闭。
// 存储错误沿用其已登记码，无码错误统一收敛为身份依赖不可用。
func (e *FirstEnrollment) AdmitFact(ctx context.Context,
	scope EnrollmentScope, fact DirectoryMemberFact) (EnrollmentOutcome, int) {
	var empty EnrollmentOutcome
	// 存储权威缺失时失败关闭，目录事实必须重新核对当前有效性。
	if e == nil || e.Store == nil {
		return empty, specconst.CodeAuthorizationDown
	}
	if code := ValidateEnrollmentScope(scope); code != specconst.CodeSuccess {
		return empty, code
	}
	now := time.Now()
	if e.Now != nil {
		now = e.Now()
	}
	if code := ValidateDirectoryFact(scope, fact, now); code != specconst.CodeSuccess {
		return empty, code
	}
	// 按权威成员键串行；跨副本仍由存储事务的唯一约束保证。
	fence := e.enrollmentFence(SerializationKey(scope, fact))
	fence.Lock()
	defer fence.Unlock()
	// 原子建档返回已生效的主体与绑定，提交未知时不得发码。
	out, err := e.Store.AtomicallyEnroll(ctx, scope, fact)
	if err != nil {
		code, _, ok := specconst.CodeOf(err)
		if !ok || code == specconst.CodeSuccess {
			return empty, specconst.CodeAuthorizationDown
		}
		return empty, code
	}
	// 成功码仍要核对持久结果，不接受部分完成的入驻事实。
	if code := ValidateEnrollmentOutcome(out); code != specconst.CodeSuccess {
		return empty, code
	}
	return out, specconst.CodeSuccess
}

// ValidateEnrollmentOutcome 只接受主体与绑定均已持久生效的回执。
func ValidateEnrollmentOutcome(out EnrollmentOutcome) int {
	// 缺任一稳定引用说明入驻未完整生效，按业务状态冲突拒绝。
	if !identifier.MatchString(out.EmployeeID) || !identifier.MatchString(out.BindingID) {
		return specconst.CodeStateConflict
	}
	return specconst.CodeSuccess
}

// ExchangeCodeAllowed 是发兑换码前的唯一领域闸门。
// 只有入驻成功且回执完整才允许继续 Complete，其余一律不发码、不签会话。
func ExchangeCodeAllowed(out EnrollmentOutcome, code int) bool {
	// 判定不读取请求参数，也不因调用方显式请求放宽。
	return code == specconst.CodeSuccess && ValidateEnrollmentOutcome(out) == specconst.CodeSuccess
}
