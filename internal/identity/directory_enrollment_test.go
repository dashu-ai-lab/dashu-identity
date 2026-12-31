package identity

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDTA-03 的表驱动反例：四元组来源键、权威目录成员键与失败关闭发码闸门。
// 并发子测试以进程内围栏与假仓储的活跃计数核对「同键只建一个主体」。
// 静态接线断言只作开发线证据，不冒充外部 DSN 的真实联库或放行结论。

var enrollmentNow = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

// enrollmentScope 给出一份可信装配侧的完整作用域。
func enrollmentScope() EnrollmentScope {
	return EnrollmentScope{Environment: "env-a", Tenant: "tenant-a", ConnectionID: "conn-a",
		DirectoryNamespace: "ns-a",
		Subject: SubjectKey{Provider: "wecom", ProviderTenantID: "corp-a",
			ProviderAppID: "app-a", ProviderSubjectID: "sub-a"}}
}

// currentMemberFact 给出当前有效的权威目录成员事实。
func currentMemberFact() DirectoryMemberFact {
	return DirectoryMemberFact{State: DirectoryFactCurrent, Namespace: "ns-a",
		MemberKey: "member-key-a", VerifiedUntil: enrollmentNow.Add(time.Minute), SourceRevision: 1}
}

type enrollmentAuthorityStub struct {
	fact  DirectoryMemberFact
	err   error
	calls atomic.Int32
}

func (a *enrollmentAuthorityStub) ResolveDirectoryMember(
	context.Context, EnrollmentScope) (DirectoryMemberFact, error) {
	a.calls.Add(1)
	return a.fact, a.err
}

// enrollmentStoreStub 按成员键记录主体，并观察是否有并发调用穿透围栏。
type enrollmentStoreStub struct {
	mu        sync.Mutex
	employees map[string]string
	active    atomic.Int32
	peak      int32
	calls     int
	created   int
	err       error
	out       EnrollmentOutcome
	override  bool
}

func (s *enrollmentStoreStub) AtomicallyEnroll(_ context.Context,
	_ EnrollmentScope, fact DirectoryMemberFact) (EnrollmentOutcome, error) {
	s.active.Add(1)
	defer s.active.Add(-1)
	// 让出调度以扩大并发窗口，围栏失效时活跃计数必然大于一。
	runtime.Gosched()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if current := s.active.Load(); current > s.peak {
		s.peak = current
	}
	if s.err != nil {
		return EnrollmentOutcome{}, s.err
	}
	if s.override {
		return s.out, nil
	}
	if s.employees == nil {
		s.employees = make(map[string]string)
	}
	employee, reused := s.employees[fact.MemberKey]
	if !reused {
		s.created++
		employee = "emp_" + strconv.Itoa(s.created)
		s.employees[fact.MemberKey] = employee
	}
	return EnrollmentOutcome{EmployeeID: employee, BindingID: "bnd_" + strconv.Itoa(s.created),
		Reused: reused}, nil
}

// newEnrollment 装配一份完整权威与假仓储，供表驱动用例复用。
func newEnrollment(fact DirectoryMemberFact, authorityErr, storeErr error) (
	*FirstEnrollment, *enrollmentAuthorityStub, *enrollmentStoreStub) {
	authority := &enrollmentAuthorityStub{fact: fact, err: authorityErr}
	store := &enrollmentStoreStub{err: storeErr}
	return &FirstEnrollment{Authority: authority, Store: store,
		Now: func() time.Time { return enrollmentNow }}, authority, store
}

// TestValidateEnrollmentScopeQuadruple 验证来源四元组与可信作用域的拒绝边界。
func TestValidateEnrollmentScopeQuadruple(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*EnrollmentScope)
		want   int
	}{
		{"完整四元组", func(*EnrollmentScope) {}, specconst.CodeSuccess},
		{"缺提供方", func(s *EnrollmentScope) { s.Subject.Provider = "" }, specconst.CodeInvalidParameter},
		{"未登记提供方", func(s *EnrollmentScope) { s.Subject.Provider = "unknown" }, specconst.CodeInvalidParameter},
		{"缺提供方租户", func(s *EnrollmentScope) { s.Subject.ProviderTenantID = "" },
			specconst.CodeInvalidParameter},
		{"缺提供方应用", func(s *EnrollmentScope) { s.Subject.ProviderAppID = "" }, specconst.CodeInvalidParameter},
		{"缺提供方主体", func(s *EnrollmentScope) { s.Subject.ProviderSubjectID = "" },
			specconst.CodeInvalidParameter},
		{"主体首尾空白", func(s *EnrollmentScope) { s.Subject.ProviderSubjectID = " sub-a" },
			specconst.CodeInvalidParameter},
		{"缺环境", func(s *EnrollmentScope) { s.Environment = "" }, specconst.CodeInvalidParameter},
		{"缺租户", func(s *EnrollmentScope) { s.Tenant = "" }, specconst.CodeInvalidParameter},
		{"缺连接引用", func(s *EnrollmentScope) { s.ConnectionID = "" }, specconst.CodeInvalidParameter},
		{"缺目录命名空间", func(s *EnrollmentScope) { s.DirectoryNamespace = "" }, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope := enrollmentScope()
			tc.mutate(&scope)
			if got := ValidateEnrollmentScope(scope); got != tc.want {
				t.Fatalf("作用域校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestSerializationKeyUsesMemberKey 验证串行坐标只取权威成员键作用域。
func TestSerializationKeyUsesMemberKey(t *testing.T) {
	scope, fact := enrollmentScope(), currentMemberFact()
	base := SerializationKey(scope, fact)
	cases := []struct {
		name   string
		mutate func(*EnrollmentScope, *DirectoryMemberFact)
		same   bool
	}{
		{"原坐标", func(*EnrollmentScope, *DirectoryMemberFact) {}, true},
		{"换连接只作路由引用", func(s *EnrollmentScope, _ *DirectoryMemberFact) { s.ConnectionID = "conn-b" }, true},
		{"换来源四元组", func(s *EnrollmentScope, _ *DirectoryMemberFact) {
			s.Subject.ProviderSubjectID = "sub-b"
		}, true},
		{"换成员键", func(_ *EnrollmentScope, f *DirectoryMemberFact) { f.MemberKey = "member-key-b" }, false},
		{"换目录命名空间", func(s *EnrollmentScope, f *DirectoryMemberFact) {
			s.DirectoryNamespace, f.Namespace = "ns-b", "ns-b"
		}, false},
		{"换租户", func(s *EnrollmentScope, _ *DirectoryMemberFact) { s.Tenant = "tenant-b" }, false},
		{"换环境", func(s *EnrollmentScope, _ *DirectoryMemberFact) { s.Environment = "env-b" }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			localScope, localFact := scope, fact
			tc.mutate(&localScope, &localFact)
			if same := SerializationKey(localScope, localFact) == base; same != tc.same {
				t.Fatalf("串行坐标 same=%t，期望 %t", same, tc.same)
			}
		})
	}
	// 多目录自动归并仍为候选门禁，显式启用请求不改变默认关闭状态。
	if CandidateEnabled(CandidateMultiDirectory, true) {
		t.Fatal("多目录自动归并不得启用")
	}
}

// TestValidateDirectoryFactFailClosed 验证目录不可核验/成员停用/冲突的正式错误码。
func TestValidateDirectoryFactFailClosed(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*DirectoryMemberFact)
		want   int
	}{
		{"当前有效成员", func(*DirectoryMemberFact) {}, specconst.CodeSuccess},
		{"目录不可核验", func(f *DirectoryMemberFact) { f.State = DirectoryFactUnavailable },
			specconst.CodeAuthorizationDown},
		{"成员停用", func(f *DirectoryMemberFact) { f.State = DirectoryFactDisabled }, specconst.CodeForbidden},
		{"身份冲突", func(f *DirectoryMemberFact) { f.State = DirectoryFactConflict }, specconst.CodeStateConflict},
		{"未知状态", func(f *DirectoryMemberFact) { f.State = "UNKNOWN" }, specconst.CodeAuthorizationDown},
		{"跨目录命名空间", func(f *DirectoryMemberFact) { f.Namespace = "ns-b" }, specconst.CodeStateConflict},
		{"缺成员键", func(f *DirectoryMemberFact) { f.MemberKey = "" }, specconst.CodeInvalidParameter},
		{"超长成员键", func(f *DirectoryMemberFact) {
			f.MemberKey = strings.Repeat("m", MaxDirectoryMemberKeyLength+1)
		}, specconst.CodeInvalidParameter},
		{"控制字符成员键", func(f *DirectoryMemberFact) { f.MemberKey = "member\nkey" },
			specconst.CodeInvalidParameter},
		{"来源修订为零", func(f *DirectoryMemberFact) { f.SourceRevision = 0 }, specconst.CodeInvalidParameter},
		{"核验窗口过期", func(f *DirectoryMemberFact) {
			f.VerifiedUntil = enrollmentNow.Add(-time.Second)
		}, specconst.CodeAuthorizationDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fact := currentMemberFact()
			tc.mutate(&fact)
			if got := ValidateDirectoryFact(enrollmentScope(), fact, enrollmentNow); got != tc.want {
				t.Fatalf("目录事实校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// enrollmentCase 描述一次入驻判定的输入与期望副作用。
type enrollmentCase struct {
	name, mutate    string
	authorityErr    error
	storeErr        error
	override        EnrollmentOutcome
	wantCode        int
	wantStoreCalls  int
	wantCodeAllowed bool
	wantReused      bool
}

// TestFirstEnrollmentAdmitDecisions 验证失败一律不发兑换码、不签发会话。
func TestFirstEnrollmentAdmitDecisions(t *testing.T) {
	cases := []enrollmentCase{
		{name: "并发首次建档", wantCode: specconst.CodeSuccess, wantStoreCalls: 1, wantCodeAllowed: true},
		{name: "目录权威不可用", authorityErr: errors.New("目录权威不可用"),
			wantCode: specconst.CodeAuthorizationDown},
		{name: "成员停用", mutate: "disabled", wantCode: specconst.CodeForbidden},
		{name: "身份冲突", mutate: "conflict", wantCode: specconst.CodeStateConflict},
		{name: "目录不可核验", mutate: "unavailable", wantCode: specconst.CodeAuthorizationDown},
		{name: "跨目录归并", mutate: "namespace", wantCode: specconst.CodeStateConflict},
		{name: "核验窗口过期", mutate: "expired", wantCode: specconst.CodeAuthorizationDown},
		{name: "提交结果未知", storeErr: specconst.Fail(specconst.CodeAuthorizationDown, "",
			errors.New("提交结果未知")), wantCode: specconst.CodeAuthorizationDown, wantStoreCalls: 1},
		{name: "绑定提交冲突", storeErr: errEnrollmentStateConflict(),
			wantCode: specconst.CodeStateConflict, wantStoreCalls: 1},
		{name: "存储裸错误", storeErr: errors.New("未带码存储故障"),
			wantCode: specconst.CodeAuthorizationDown, wantStoreCalls: 1},
		{name: "存储错误携带成功码", storeErr: &specconst.CodedError{
			Code: specconst.CodeSuccess, Message: "错误结论误标成功",
		}, wantCode: specconst.CodeAuthorizationDown, wantStoreCalls: 1},
		{name: "部分完成回执", override: EnrollmentOutcome{EmployeeID: "emp_a"},
			wantCode: specconst.CodeStateConflict, wantStoreCalls: 1},
		{name: "非法四元组", mutate: "invalid-scope", wantCode: specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fact := currentMemberFact()
			switch tc.mutate {
			case "disabled":
				fact.State = DirectoryFactDisabled
			case "conflict":
				fact.State = DirectoryFactConflict
			case "unavailable":
				fact.State = DirectoryFactUnavailable
			case "namespace":
				fact.Namespace = "ns-b"
			case "expired":
				fact.VerifiedUntil = enrollmentNow.Add(-time.Second)
			}
			coordinator, authority, store := newEnrollment(fact, tc.authorityErr, tc.storeErr)
			if tc.override != (EnrollmentOutcome{}) {
				store.override, store.out = true, tc.override
			}
			scope := enrollmentScope()
			if tc.mutate == "invalid-scope" {
				scope.Subject.ProviderSubjectID = ""
			}
			out, code := coordinator.Admit(context.Background(), scope)
			if code != tc.wantCode || ExchangeCodeAllowed(out, code) != tc.wantCodeAllowed ||
				store.calls != tc.wantStoreCalls {
				t.Fatalf("入驻判定不符：code=%d 发码=%t 存储调用=%d，期望 code=%d 发码=%t 调用=%d",
					code, ExchangeCodeAllowed(out, code), store.calls,
					tc.wantCode, tc.wantCodeAllowed, tc.wantStoreCalls)
			}
			if tc.wantCode != specconst.CodeSuccess && out != (EnrollmentOutcome{}) {
				t.Fatalf("失败时不得返回部分完成事实：%+v", out)
			}
			if tc.wantCode == specconst.CodeSuccess && out.Reused != tc.wantReused {
				t.Fatalf("主体复用标志 %t，期望 %t", out.Reused, tc.wantReused)
			}
			// 非法作用域不得触发目录权威；其余判定只在线核验一次。
			wantAuthority := int32(1)
			if tc.mutate == "invalid-scope" {
				wantAuthority = 0
			}
			if authority.calls.Load() != wantAuthority {
				t.Fatalf("目录权威调用 %d 次，期望 %d", authority.calls.Load(), wantAuthority)
			}
		})
	}
}

// errEnrollmentStateConflict 构造带登记码的建档冲突错误。
func errEnrollmentStateConflict() error {
	return specconst.Fail(specconst.CodeStateConflict, "", errors.New("绑定已指向其他员工"))
}

// TestFirstEnrollmentMissingAuthorities 验证缺权威与 nil 协调器失败关闭。
func TestFirstEnrollmentMissingAuthorities(t *testing.T) {
	cases := []struct {
		name        string
		coordinator *FirstEnrollment
	}{
		{"空协调器", nil},
		{"缺目录权威", &FirstEnrollment{Store: &enrollmentStoreStub{}}},
		{"缺建档存储", &FirstEnrollment{Authority: &enrollmentAuthorityStub{fact: currentMemberFact()}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code := tc.coordinator.Admit(context.Background(), enrollmentScope())
			if code != specconst.CodeAuthorizationDown || ExchangeCodeAllowed(out, code) {
				t.Fatalf("缺权威应失败关闭且不发码：code=%d out=%+v", code, out)
			}
		})
	}
}

// TestFirstEnrollmentConcurrentFirstLogin 验证同成员键并发只建一个内部主体。
func TestFirstEnrollmentConcurrentFirstLogin(t *testing.T) {
	cases := []struct {
		name         string
		memberKeys   []string
		wantSubjects int
		maxPeak      int32
	}{
		{"同键并发首次登录", []string{"member-key-a", "member-key-a", "member-key-a",
			"member-key-a", "member-key-a", "member-key-a", "member-key-a", "member-key-a"}, 1, 1},
		{"不同成员键并发", []string{"member-key-a", "member-key-b", "member-key-c", "member-key-d"}, 4, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &enrollmentStoreStub{}
			coordinator := &FirstEnrollment{Store: store,
				Now: func() time.Time { return enrollmentNow }}
			results := make([]EnrollmentOutcome, len(tc.memberKeys))
			codes := make([]int, len(tc.memberKeys))
			var group sync.WaitGroup
			for index := range tc.memberKeys {
				group.Add(1)
				go func(i int) {
					defer group.Done()
					fact := currentMemberFact()
					fact.MemberKey = tc.memberKeys[i]
					results[i], codes[i] = coordinator.AdmitFact(context.Background(),
						enrollmentScope(), fact)
				}(index)
			}
			group.Wait()
			for index := range results {
				if codes[index] != specconst.CodeSuccess ||
					!ExchangeCodeAllowed(results[index], codes[index]) {
					t.Fatalf("并发第 %d 次入驻失败：code=%d out=%+v", index, codes[index], results[index])
				}
			}
			// 同键只允许一个调用进入存储；不同键可按各自坐标并行。
			if store.created != tc.wantSubjects || store.peak < 1 || store.peak > tc.maxPeak {
				t.Fatalf("并发建档不符：主体 %d（期望 %d），存储并发峰值 %d（上限 %d）",
					store.created, tc.wantSubjects, store.peak, tc.maxPeak)
			}
			if tc.wantSubjects == 1 {
				for index := range results {
					if results[index].EmployeeID != results[0].EmployeeID {
						t.Fatal("同成员键并发不得创建第二份主体")
					}
				}
			}
		})
	}
}

// TestDirectoryFactHasNoProfileFields 断言目录事实不含姓名/邮箱/手机号与布尔未知位。
func TestDirectoryFactHasNoProfileFields(t *testing.T) {
	cases := []struct {
		name, field string
	}{
		{"姓名", "Name"}, {"邮箱", "Email"}, {"手机号", "Phone"}, {"手机", "Mobile"},
	}
	factType := reflect.TypeOf(DirectoryMemberFact{})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, exists := factType.FieldByName(tc.field); exists {
				t.Fatalf("目录事实不得包含资料字段 %s", tc.field)
			}
		})
	}
	for index := 0; index < factType.NumField(); index++ {
		t.Run("字段类型"+factType.Field(index).Name, func(t *testing.T) {
			if factType.Field(index).Type.Kind() == reflect.Bool {
				t.Fatal("布尔字段不得用于表达目录事实未知")
			}
		})
	}
}
