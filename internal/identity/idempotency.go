package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 本文件按 IDCA-05 与 D9 集中处理幂等键域、规范化摘要与重复先验权。
// 键域绑定租户、环境、可信调用方与操作，不跨这四项复用同一个键。
// 幂等保留期 IDEM_02 仍是 GATE_PENDING，本组件只作进程内短窗围栏，不推定冻结值。
// 诊断细节与业务参数原文不写入响应，失败一律取登记码与可安全展示描述。
// 行为不变量：先验权必须先于任何业务写入取得，且一次写入只由首次提交触发。
// 已确认记录只回放原回执，异参提交一律拒绝且不披露首笔是否生效。
// 结果未知时记录保持待决，按原键查证只得到原回执或正式依赖错误。
// 键与作用域都来自可信上下文，追踪头、请求号与自报字段不参与键域判定。
// 本组件不持久化、不缓存授权许可，也不替代权威存储的事务去重。

const (
	// 请求头名称集中声明，避免各写入口硬编码字符串。
	idempotencyKeyHeader = "Idempotency-Key"
	// 作用域分隔符不可出现在 id 字符类中，保证四元组拼接无边界歧义。
	idempotencyScopeSeparator = "\x00"
)

// IdempotencyScope 由可信装配上下文给出，不接受请求头自报租户或调用方。
// 四项都必须是规范的稳定标识，操作名按登记契约填写，不按接口数量扩号。
// 租户与环境决定隔离边界，调用方决定可信身份，操作决定命令空间。
type IdempotencyScope struct {
	Tenant      string
	Environment string
	Caller      string
	Operation   string
}

// IdempotencyDecision 是先验权判定，不含上游原文或原因链。
// Write 仅在首次取得先验权时为真；Receipt 仅在同键同参重放时非空。
// Code 只取已登记六位码或成功码，传输层不再从文案猜码。
type IdempotencyDecision struct {
	Code    int
	Receipt []byte
	Write   bool
}

// idempotencyRecord 只保存摘要与已确认回执；未确认即写结果未知。
// 摘要不保存业务参数原文，回执不保存令牌、验证码或证明原文。
type idempotencyRecord struct {
	digest    string
	receipt   []byte
	confirmed bool
}

// IdempotencyGuard 在写入前取得先验权，并按原键保留已确认回执。
// 并发提交由互斥保护，重复提交不得越过先验权执行第二笔。
// 只登记短窗状态，不因进程重启或超时凭空补出历史成功结论。
type IdempotencyGuard struct {
	mu      sync.Mutex
	records map[string]idempotencyRecord
}

// NewIdempotencyGuard 建立空的短窗围栏；不加载 fixture、不伪造历史回执。
func NewIdempotencyGuard() *IdempotencyGuard {
	// 空映射是唯一初值，任何已确认结论都来自实际写入回调。
	return &IdempotencyGuard{records: make(map[string]idempotencyRecord)}
}

func (s IdempotencyScope) valid() bool {
	// 四项均由可信上下文给出，任何一项不规范都不允许进入键域。
	// 沿用 id 字符类判定，不另造第二套标识符规则。
	return identifier.MatchString(s.Tenant) && identifier.MatchString(s.Environment) &&
		identifier.MatchString(s.Caller) && identifier.MatchString(s.Operation)
}

func scopeKey(scope IdempotencyScope, key string) string {
	// 分隔符不在 id 字符类中，拼接结果不会把不同四元组折叠成同键。
	// 键域比较只发生在服务端，不把拼接结果回显给调用方。
	return strings.Join([]string{scope.Tenant, scope.Environment, scope.Caller,
		scope.Operation, key}, idempotencyScopeSeparator)
}

// ReadIdempotencyKey 校验 `[A-Za-z0-9_-]{16,128}` 键域并返回已登记码。
// 缺键、空键、重复头与不合规取值分别收敛为缺参数或参数不合法。
func ReadIdempotencyKey(r *http.Request) (string, int) {
	// 只允许恰好一个键；重复头不按第一个或最后一个做隐式选择。
	keys := r.Header.Values(idempotencyKeyHeader)
	if len(keys) == 0 || (len(keys) == 1 && keys[0] == "") {
		// 缺键与空键同属缺必填请求头，不自行生成随机键。
		return "", specconst.CodeMissingParameter
	}
	if len(keys) != 1 || !idemKey.MatchString(keys[0]) {
		// 键格式沿用仓内既有 idemKey，不另立正则口径。
		return "", specconst.CodeInvalidParameter
	}
	return keys[0], specconst.CodeSuccess
}

// NormalizedDigest 给出与字段到达顺序无关的规范化业务参数摘要。
// 递归拒绝重复键、非对象尾随值与附加 JSON 值，摘要不记录参数原文。
func NormalizedDigest(raw []byte) (string, int) {
	// UseNumber 保留数字字面量，避免大整数经浮点转换后摘要漂移。
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	value, ok := canonicalValue(d)
	// 业务参数摘要只接受对象，非对象与重复键都不进入键域判定。
	if object, isObject := value.(map[string]any); !ok || !isObject || object == nil {
		return "", specconst.CodeInvalidStructure
	}
	// 尾部只允许 EOF，杜绝把附加 JSON 值拼进同一摘要。
	if _, err := d.Token(); err != io.EOF {
		return "", specconst.CodeInvalidStructure
	}
	// 规范化字节由按键排序的映射重新编码，与请求到达顺序无关。
	canonical, err := json.Marshal(value)
	if err != nil {
		return "", specconst.CodeInvalidStructure
	}
	// 只对外提供定长摘要，不回显参数原文或秘密字段。
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), specconst.CodeSuccess
}

// canonicalValue 按键名重排对象并保留数组顺序，数字用原始字面量避免精度漂移。
// 返回布尔值表示结构是否合法，不构造裸错误，也不用错误信息猜测错误码。
func canonicalValue(d *json.Decoder) (any, bool) {
	token, err := d.Token()
	if err != nil {
		return nil, false
	}
	switch v := token.(type) {
	case json.Delim:
		if v == '{' {
			// 对象逐键解析，键名重复直接判为结构不合法。
			object := map[string]any{}
			for d.More() {
				field, err := d.Token()
				if err != nil {
					return nil, false
				}
				name, ok := field.(string)
				if !ok {
					return nil, false
				}
				if _, exists := object[name]; exists {
					// 重复键不允许后者覆盖前者，避免摘要被悄悄改写。
					return nil, false
				}
				value, ok := canonicalValue(d)
				if !ok {
					return nil, false
				}
				object[name] = value
			}
			if end, err := d.Token(); err != nil || end != json.Delim('}') {
				return nil, false
			}
			return object, true
		}
		if v == '[' {
			// 数组顺序是业务语义的一部分，不重排、不去重。
			items := []any{}
			for d.More() {
				value, ok := canonicalValue(d)
				if !ok {
					return nil, false
				}
				items = append(items, value)
			}
			if end, err := d.Token(); err != nil || end != json.Delim(']') {
				return nil, false
			}
			return items, true
		}
		// 关闭分隔符出现在值位置说明结构已被破坏。
		return nil, false
	default:
		// 标量、null 与数字字面量原样保留，由映射排序消除字段顺序差异。
		return v, true
	}
}

// Prior 在业务写入之前取得先验权，返回登记码或可重放的原回执。
// 同键同参返回原回执，同键异参返回 409002，写结果未知返回正式依赖错误。
func (g *IdempotencyGuard) Prior(scope IdempotencyScope, key, digest string) IdempotencyDecision {
	// 作用域、键与摘要任一不合规都不进入记录表。
	if !scope.valid() || !idemKey.MatchString(key) || digest == "" {
		return IdempotencyDecision{Code: specconst.CodeInvalidParameter}
	}
	// 查表与登记待决摘要在同一临界区完成，防止并发双写。
	g.mu.Lock()
	defer g.mu.Unlock()
	id := scopeKey(scope, key)
	record, exists := g.records[id]
	if !exists {
		// 首次提交只登记待决摘要并取得先验权，未确认前不得视作成功。
		g.records[id] = idempotencyRecord{digest: digest}
		return IdempotencyDecision{Write: true}
	}
	if record.digest != digest {
		// 原键先验权拒绝异参第二笔，且不说明首笔是否生效。
		return IdempotencyDecision{Code: specconst.CodeIdempotencyConflict}
	}
	if !record.confirmed {
		// 写结果未知仍按原键待决，不换键重做、不伪造成功。
		return IdempotencyDecision{Code: specconst.CodeAuthorizationDown}
	}
	// 回执按副本返回，调用方改写不会影响已登记结论。
	return IdempotencyDecision{Receipt: append([]byte(nil), record.receipt...)}
}

// Confirm 只确认同键同摘要的本次写入，空回执不视为成功。
func (g *IdempotencyGuard) Confirm(scope IdempotencyScope, key, digest string, receipt []byte) bool {
	// 空回执代表结果未知，不允许把待决记录写成已确认。
	if !scope.valid() || !idemKey.MatchString(key) || len(receipt) == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	id := scopeKey(scope, key)
	record, ok := g.records[id]
	// 只有首次取得先验权的同摘要记录可被确认一次。
	if !ok || record.confirmed || record.digest != digest {
		return false
	}
	// 回执按副本保存，避免调用方后续改写影响重放结果。
	g.records[id] = idempotencyRecord{digest: digest,
		receipt: append([]byte(nil), receipt...), confirmed: true}
	return true
}

// Inspect 按原键原操作查证，只返回原回执或正式依赖错误，不触发写入。
// 换键查证不会命中其他键的回执，也不会隐式创建待决记录。
func (g *IdempotencyGuard) Inspect(scope IdempotencyScope, key string) IdempotencyDecision {
	if !scope.valid() || !idemKey.MatchString(key) {
		return IdempotencyDecision{Code: specconst.CodeInvalidParameter}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	record, ok := g.records[scopeKey(scope, key)]
	if !ok {
		// 无记录不伪造成功，也不把未知键写成一次新提交。
		return IdempotencyDecision{Code: specconst.CodeNotFound}
	}
	if !record.confirmed {
		// 结果未知返回正式依赖错误，供调用方沿原键继续查证。
		return IdempotencyDecision{Code: specconst.CodeAuthorizationDown}
	}
	return IdempotencyDecision{Receipt: append([]byte(nil), record.receipt...)}
}

// IdempotencyWriteHandler 把先验权包在写操作之前，拒绝不触发业务写入。
// write 返回已确认回执；任何错误都使结果保持未知，不换键重做、不伪造成功。
// 作用域由装配方注入，处理器不读取请求头推导租户或调用方。
func IdempotencyWriteHandler(scope IdempotencyScope, guard *IdempotencyGuard,
	write func(context.Context, []byte) ([]byte, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 键校验先于任何报文读取与业务写入。
		key, code := ReadIdempotencyKey(r)
		if code != specconst.CodeSuccess {
			writeIdempotencyFailure(w, code)
			return
		}
		// 载荷上限由外层入口施加，此处只读已限流的请求体。
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeIdempotencyFailure(w, specconst.CodeInvalidStructure)
			return
		}
		// 摘要不合格的报文不进入先验权，也不触发去重登记。
		digest, code := NormalizedDigest(raw)
		if code != specconst.CodeSuccess {
			writeIdempotencyFailure(w, code)
			return
		}
		// 先验权判定是写入前的最后一道门，拒绝码直接映射为响应。
		decision := guard.Prior(scope, key, digest)
		if decision.Code != specconst.CodeSuccess {
			writeIdempotencyFailure(w, decision.Code)
			return
		}
		if !decision.Write {
			// 同键同参只重放原回执，不重复调用写回调。
			writeIdempotencyReceipt(w, decision.Receipt)
			return
		}
		// 只有首次提交执行写回调，回调错误不改写为成功。
		receipt, err := write(r.Context(), raw)
		if err != nil {
			// 结果未知时待决记录不确认，传输层只按层间错误取码映射。
			writeCodedFailure(w, err)
			return
		}
		if !guard.Confirm(scope, key, digest, receipt) {
			// 确认失败同样保持结果未知，不返回伪造的回执。
			writeIdempotencyFailure(w, specconst.CodeAuthorizationDown)
			return
		}
		writeIdempotencyReceipt(w, receipt)
	})
}

// writeIdempotencyFailure 只取登记码与可安全展示描述，不泄漏原因链。
func writeIdempotencyFailure(w http.ResponseWriter, code int) {
	// 描述与状态等式都由登记表给出，传输层只做取码映射。
	response, status, _ := specconst.Failure(code, specconst.StatusOf(code))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(response)
}

// writeCodedFailure 由传输层按层间带码错误取码映射，不从文案猜码或改写状态。
// 无码错误收敛为托管配置错误，原因链只用于诊断，不进入响应正文。
func writeCodedFailure(w http.ResponseWriter, err error) {
	// CodeOf 沿原因链找出首个具名错误，跨层包装沿用其登记码。
	code, _, ok := specconst.CodeOf(err)
	if !ok {
		// 裸错误只暴露收敛后的登记码与描述，不暴露上游原文或哨兵文案。
		writeIdempotencyFailure(w, specconst.CodeManagedConfigError)
		return
	}
	// 状态等式与描述统一由登记表给出，传输层不另行拼接。
	writeIdempotencyFailure(w, code)
}

// writeIdempotencyReceipt 用统一三字段信封返回原回执，不附加诊断字段。
func writeIdempotencyReceipt(w http.ResponseWriter, receipt []byte) {
	// 成功码与描述取登记表常量，data 只放业务回执原文。
	writeJSON(w, http.StatusOK, specconst.CodeSuccess, specconst.MessageSuccess,
		json.RawMessage(receipt))
}
