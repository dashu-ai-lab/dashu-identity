package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// IDTA-06 的表驱动反例：专用 mTLS、来源修订单调、active 语义与失败关闭。
// 本期只作机制层模拟／隔离组件级证据，真实联库与放行仍按阻塞登记。

const (
	bindingTestPin        = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	bindingControlTestPin = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	bindingTestMember     = "member:stable:1"
	bindingTestSubject    = "person:1"
	bindingTestEmployee   = "employee_1"
	bindingTestFreshness  = 15 * time.Minute
	bindingTestWorkers    = 6
	bindingTestItems      = 12
)

// bindingTestNow 固定判定时钟，避免用例受机器时间影响。
var bindingTestNow = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

func bindingTestScope() DirectorySyncScope {
	return DirectorySyncScope{
		Environment: "prod", Tenant: "personal", ConnectionID: "corp-pilot",
		DirectoryNamespace: "ns-a", FreshnessLimit: bindingTestFreshness,
	}
}

func bindingTestEvent() BindingSyncEvent {
	return BindingSyncEvent{
		DirectoryMemberRef: bindingTestMember,
		ProviderSubjectID:  bindingTestSubject,
		EmployeeID:         bindingTestEmployee,
		SourceRevision:     8,
		Active:             true,
		Freshness:          BindingSyncCheckable,
		VerifiedAt:         bindingTestNow.Add(-time.Minute),
		VerifiedUntil:      bindingTestNow.Add(5 * time.Minute),
	}
}

func bindingTestPeer() DirectorySyncPeer {
	return DirectorySyncPeer{
		Operation: BindingSyncOperation, CertificatePin: bindingTestPin,
		ControlPlanePin: bindingControlTestPin, TLSVerified: true, Registered: true,
	}
}

func bindingTestMark(event BindingSyncEvent) DirectorySyncWatermark {
	return DirectorySyncWatermark{
		ConnectionID: "corp-pilot", BindingState: BindingSyncActive,
		SourceRevision: event.SourceRevision - 1, Active: true,
		VerifiedUntil: event.VerifiedUntil,
	}
}

func bindingTestOutcome(event BindingSyncEvent) BindingSyncOutcome {
	return BindingSyncOutcome{
		DirectoryMemberRef: event.DirectoryMemberRef, SourceRevision: event.SourceRevision,
		Active: event.Active, VerifiedUntil: event.VerifiedUntil,
		Reused: true, TerminalPreserved: true,
	}
}

// TestValidateDirectorySyncPeer 断言仅登记且独立的已核验 mTLS 身份可进入。
func TestValidateDirectorySyncPeer(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*DirectorySyncPeer)
		want   int
	}{
		{"专用已核验证书", nil, specconst.CodeSuccess},
		{"控制面 pin 非法不误拒", func(p *DirectorySyncPeer) { p.ControlPlanePin = "bad" }, specconst.CodeSuccess},
		{"无已核验 TLS 链", func(p *DirectorySyncPeer) { p.TLSVerified = false }, specconst.CodeUnauthenticated},
		{"pin 格式非法", func(p *DirectorySyncPeer) { p.CertificatePin = "short" }, specconst.CodeUnauthenticated},
		{"未登记身份", func(p *DirectorySyncPeer) { p.Registered = false }, specconst.CodeForbidden},
		{"操作名不符", func(p *DirectorySyncPeer) {
			p.Operation = "verifyPlatformSession"
		}, specconst.CodeForbidden},
		{"共用控制面证书", func(p *DirectorySyncPeer) {
			p.ControlPlanePin = bindingTestPin
		}, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			peer := bindingTestPeer()
			if tc.mutate != nil {
				tc.mutate(&peer)
			}
			if got := ValidateDirectorySyncPeer(peer); got != tc.want {
				t.Fatalf("专用判权返回 %d，期望 %d", got, tc.want)
			}
			if tc.want != specconst.CodeSuccess && specconst.StatusOf(tc.want) >= 500 {
				t.Fatal("身份拒绝不得写成依赖不可用")
			}
		})
	}
}

// TestValidateBindingSyncEvent 断言作用域、稳定引用与源事件形状。
func TestValidateBindingSyncEvent(t *testing.T) {
	cases := []struct {
		name        string
		mutateScope func(*DirectorySyncScope)
		mutateEvent func(*BindingSyncEvent)
		want        int
	}{
		{"合法权威事件", nil, nil, specconst.CodeSuccess},
		{"环境为空", func(s *DirectorySyncScope) { s.Environment = "" }, nil, specconst.CodeInvalidParameter},
		{"连接为空", func(s *DirectorySyncScope) { s.ConnectionID = "" }, nil, specconst.CodeInvalidParameter},
		{"无新鲜度上限", func(s *DirectorySyncScope) { s.FreshnessLimit = 0 }, nil, specconst.CodeInvalidParameter},
		{"成员引用带控制字符", nil, func(e *BindingSyncEvent) {
			e.DirectoryMemberRef = "member\n1"
		}, specconst.CodeInvalidParameter},
		{"来源键为空", nil, func(e *BindingSyncEvent) { e.ProviderSubjectID = "" }, specconst.CodeInvalidParameter},
		{"员工标识为空", nil, func(e *BindingSyncEvent) { e.EmployeeID = "" }, specconst.CodeInvalidParameter},
		{"零来源修订", nil, func(e *BindingSyncEvent) { e.SourceRevision = 0 }, specconst.CodeInvalidParameter},
		{"核验窗口倒置", nil, func(e *BindingSyncEvent) {
			e.VerifiedUntil = e.VerifiedAt
		}, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope, event := bindingTestScope(), bindingTestEvent()
			if tc.mutateScope != nil {
				tc.mutateScope(&scope)
			}
			if tc.mutateEvent != nil {
				tc.mutateEvent(&event)
			}
			if got := ValidateBindingSyncEvent(scope, event); got != tc.want {
				t.Fatalf("形状校验返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateBindingSyncFreshness 断言超期与不可核验统一失败关闭。
func TestValidateBindingSyncFreshness(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*DirectorySyncScope, *BindingSyncEvent)
		now    time.Time
		want   int
	}{
		{"窗口内可核验", nil, bindingTestNow, specconst.CodeSuccess},
		{"权威读回不可用", func(_ *DirectorySyncScope, e *BindingSyncEvent) {
			e.Freshness = BindingSyncUncheckable
		}, bindingTestNow, specconst.CodeAuthorizationDown},
		{"未知新鲜度枚举", func(_ *DirectorySyncScope, e *BindingSyncEvent) {
			e.Freshness = "UNKNOWN"
		}, bindingTestNow, specconst.CodeAuthorizationDown},
		{"核验有效期超期", func(_ *DirectorySyncScope, e *BindingSyncEvent) {
			e.VerifiedUntil = bindingTestNow.Add(-time.Second)
		}, bindingTestNow, specconst.CodeAuthorizationDown},
		{"事实年龄超过上限", nil, bindingTestNow.Add(bindingTestFreshness), specconst.CodeAuthorizationDown},
		{"窗口超过获批上限", func(s *DirectorySyncScope, _ *BindingSyncEvent) {
			s.FreshnessLimit = time.Minute
		}, bindingTestNow, specconst.CodeAuthorizationDown},
		{"缺权威时钟", nil, time.Time{}, specconst.CodeAuthorizationDown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope, event := bindingTestScope(), bindingTestEvent()
			if tc.mutate != nil {
				tc.mutate(&scope, &event)
			}
			if got := ValidateBindingSyncFreshness(scope, event, tc.now); got != tc.want {
				t.Fatalf("新鲜度判定返回 %d，期望 %d", got, tc.want)
			}
			if tc.want != specconst.CodeSuccess && specconst.StatusOf(tc.want) != 503 {
				t.Fatal("失败关闭必须返回正式依赖错误")
			}
		})
	}
}

// TestDecideBindingSync 断言旧版本、同版本异参、迟到终态与新版本推进。
func TestDecideBindingSync(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*BindingSyncEvent, *DirectorySyncWatermark)
		want   int
		apply  bool
		dedupe bool
	}{
		{"新版本连续推进", nil, specconst.CodeSuccess, true, false},
		{"旧版本迟到拒绝", func(e *BindingSyncEvent, m *DirectorySyncWatermark) {
			m.SourceRevision = e.SourceRevision + 3
			m.TerminalDisabled = true
		}, specconst.CodeStateConflict, false, false},
		{"同版本 active 异参", func(e *BindingSyncEvent, m *DirectorySyncWatermark) {
			m.SourceRevision = e.SourceRevision
			m.Active = false
		}, specconst.CodeIdempotencyConflict, false, false},
		{"同版本期限异参", func(e *BindingSyncEvent, m *DirectorySyncWatermark) {
			m.SourceRevision = e.SourceRevision
			m.VerifiedUntil = e.VerifiedUntil.Add(time.Minute)
		}, specconst.CodeIdempotencyConflict, false, false},
		{"同版本同参幂等回执", func(e *BindingSyncEvent, m *DirectorySyncWatermark) {
			m.SourceRevision = e.SourceRevision
		}, specconst.CodeSuccess, false, true},
		{"新版本新鲜度超期", func(e *BindingSyncEvent, _ *DirectorySyncWatermark) {
			e.Freshness = BindingSyncUncheckable
		}, specconst.CodeAuthorizationDown, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event, mark := bindingTestEvent(), bindingTestMark(bindingTestEvent())
			if tc.mutate != nil {
				tc.mutate(&event, &mark)
			}
			decision, code := DecideBindingSync(bindingTestScope(), event, mark, bindingTestNow)
			if code != tc.want || decision.Apply != tc.apply || decision.Dedupe != tc.dedupe {
				t.Fatalf("判定 %d apply=%t dedupe=%t，期望 %d/%t/%t",
					code, decision.Apply, decision.Dedupe, tc.want, tc.apply, tc.dedupe)
			}
			// 权威终态与撤销事实不因任何事件分支被回退。
			if !decision.TerminalPreserved {
				t.Fatal("终态未保持")
			}
			// 迟到事件不发 412001，也不得改写停用状态。
			if code == specconst.CodePreconditionFailed {
				t.Fatal("迟到事件误发前置条件失败")
			}
			if tc.want == specconst.CodeStateConflict &&
				specconst.StatusOf(code) != specconst.StatusOf(specconst.CodeStateConflict) {
				t.Fatal("旧版本未按正式状态拒绝")
			}
			if !tc.apply && !tc.dedupe && !decision.SensitiveGateDenied {
				t.Fatal("拒绝分支未关闭受影响敏感操作")
			}
		})
	}
}

// TestValidateBindingSyncOutcome 断言回执不变量与单连接解绑边界。
func TestValidateBindingSyncOutcome(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*BindingSyncOutcome)
		want   int
	}{
		{"合法复用回执", nil, specconst.CodeSuccess},
		{"合法原子建档回执", func(o *BindingSyncOutcome) {
			o.Reused, o.AtomicallyCreated = false, true
		}, specconst.CodeSuccess},
		{"修订被回退", func(o *BindingSyncOutcome) { o.SourceRevision-- }, specconst.CodeStateConflict},
		{"active 被改写", func(o *BindingSyncOutcome) { o.Active = false }, specconst.CodeStateConflict},
		{"核验期限被延长", func(o *BindingSyncOutcome) {
			o.VerifiedUntil = o.VerifiedUntil.Add(time.Minute)
		}, specconst.CodeStateConflict},
		{"成员引用被换绑", func(o *BindingSyncOutcome) {
			o.DirectoryMemberRef = "member:other"
		}, specconst.CodeStateConflict},
		{"复用与建档同时成立", func(o *BindingSyncOutcome) {
			o.AtomicallyCreated = true
		}, specconst.CodeStateConflict},
		{"复用与建档同时缺失", func(o *BindingSyncOutcome) {
			o.Reused = false
		}, specconst.CodeStateConflict},
		{"终态未保持", func(o *BindingSyncOutcome) {
			o.TerminalPreserved = false
		}, specconst.CodeStateConflict},
		{"撤销事实被回退", func(o *BindingSyncOutcome) {
			o.RevocationRolledBack = true
		}, specconst.CodeStateConflict},
		{"其他有效连接被撤销", func(o *BindingSyncOutcome) {
			o.OtherConnectionsRevoked = true
		}, specconst.CodeStateConflict},
		{"员工全局停用", func(o *BindingSyncOutcome) {
			o.EmployeeGloballyDisabled = true
		}, specconst.CodeStateConflict},
		{"敏感闸门被关闭", func(o *BindingSyncOutcome) {
			o.SensitiveGateDenied = true
		}, specconst.CodeStateConflict},
		{"撤销连接越界", func(o *BindingSyncOutcome) {
			o.RevokedConnection = "other-connection"
		}, specconst.CodeStateConflict},
		{"本连接解绑撤销", func(o *BindingSyncOutcome) {
			o.RevokedConnection = "corp-pilot"
		}, specconst.CodeSuccess},
	}
	event, mark := bindingTestEvent(), bindingTestMark(bindingTestEvent())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := bindingTestOutcome(event)
			if tc.mutate != nil {
				tc.mutate(&out)
			}
			if got := ValidateBindingSyncOutcome(event, mark, out); got != tc.want {
				t.Fatalf("回执核对返回 %d，期望 %d", got, tc.want)
			}
		})
	}
}

type bindingWatermarkStub struct {
	mark  DirectorySyncWatermark
	err   error
	calls int
}

func (s *bindingWatermarkStub) ReadBindingWatermark(context.Context,
	DirectorySyncScope, BindingSyncEvent) (DirectorySyncWatermark, error) {
	s.calls++
	return s.mark, s.err
}

type bindingEventStoreStub struct {
	out   BindingSyncOutcome
	err   error
	calls int
}

func (s *bindingEventStoreStub) ApplyBindingSyncEvent(context.Context,
	DirectorySyncScope, BindingSyncEvent) (BindingSyncOutcome, error) {
	s.calls++
	return s.out, s.err
}

// TestBindingSyncAdmissionApply 断言失败关闭、迟到不写入与敏感闸门。
func TestBindingSyncAdmissionApply(t *testing.T) {
	event := bindingTestEvent()
	down := specconst.Fail(specconst.CodeDependencyUnavailable, "",
		errors.New("authoritative read unavailable"))
	cases := []struct {
		name       string
		peer       DirectorySyncPeer
		mutate     func(*BindingSyncEvent)
		mark       DirectorySyncWatermark
		readErr    error
		storeErr   error
		out        BindingSyncOutcome
		want       int
		storeCalls int
	}{
		{"新版本原子推进", bindingTestPeer(), nil, bindingTestMark(event), nil, nil,
			bindingTestOutcome(event), specconst.CodeSuccess, 1},
		{"专用判权拒绝", func() DirectorySyncPeer {
			p := bindingTestPeer()
			p.Registered = false
			return p
		}(), nil, bindingTestMark(event), nil, nil, bindingTestOutcome(event),
			specconst.CodeForbidden, 0},
		{"形状不合法", bindingTestPeer(), func(e *BindingSyncEvent) {
			e.SourceRevision = 0
		}, bindingTestMark(event), nil, nil, bindingTestOutcome(event),
			specconst.CodeInvalidParameter, 0},
		{"权威读回不可用", bindingTestPeer(), nil, bindingTestMark(event), down, nil,
			bindingTestOutcome(event), specconst.CodeDependencyUnavailable, 0},
		{"迟到事件不写入", bindingTestPeer(), nil, func() DirectorySyncWatermark {
			m := bindingTestMark(event)
			m.SourceRevision = event.SourceRevision + 2
			m.TerminalDisabled = true
			return m
		}(), nil, nil, bindingTestOutcome(event), specconst.CodeStateConflict, 0},
		{"同版本异参不写入", bindingTestPeer(), nil, func() DirectorySyncWatermark {
			m := bindingTestMark(event)
			m.SourceRevision = event.SourceRevision
			m.Active = false
			return m
		}(), nil, nil, bindingTestOutcome(event), specconst.CodeIdempotencyConflict, 0},
		{"事务带码错误沿用", bindingTestPeer(), nil, bindingTestMark(event), nil, down,
			bindingTestOutcome(event), specconst.CodeDependencyUnavailable, 1},
		{"回执不变量冲突", bindingTestPeer(), nil, bindingTestMark(event), nil, nil,
			BindingSyncOutcome{}, specconst.CodeStateConflict, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := event
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			reader := &bindingWatermarkStub{mark: tc.mark, err: tc.readErr}
			store := &bindingEventStoreStub{out: tc.out, err: tc.storeErr}
			a := &BindingSyncAdmission{Scope: bindingTestScope(), Watermark: reader,
				Store: store, Now: func() time.Time { return bindingTestNow }}
			out, code := a.Apply(context.Background(), tc.peer, in)
			if code != tc.want || store.calls != tc.storeCalls {
				t.Fatalf("协调结果码=%d 写入=%d，期望 %d/%d",
					code, store.calls, tc.want, tc.storeCalls)
			}
			if BindingSyncSensitiveAllowed(out, code) != (tc.want == specconst.CodeSuccess) {
				t.Fatal("敏感准入闸门与判定码不一致")
			}
			// 权威读回在专用判权与形状拒绝后不应发生。
			if tc.want == specconst.CodeForbidden || tc.want == specconst.CodeInvalidParameter {
				if reader.calls != 0 {
					t.Fatal("非法输入消耗了权威读回")
				}
			}
		})
	}
}

// TestBindingSyncAdmissionMissingAuthority 断言缺依赖一律失败关闭。
func TestBindingSyncAdmissionMissingAuthority(t *testing.T) {
	full := &BindingSyncAdmission{Scope: bindingTestScope(),
		Watermark: &bindingWatermarkStub{mark: bindingTestMark(bindingTestEvent())},
		Store:     &bindingEventStoreStub{out: bindingTestOutcome(bindingTestEvent())},
		Now:       func() time.Time { return bindingTestNow }}
	cases := []struct {
		name   string
		mutate func(*BindingSyncAdmission)
	}{
		{"空协调器", nil},
		{"缺水位置读", func(a *BindingSyncAdmission) { a.Watermark = nil }},
		{"缺事务适配", func(a *BindingSyncAdmission) { a.Store = nil }},
		{"缺权威时钟", func(a *BindingSyncAdmission) { a.Now = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var a *BindingSyncAdmission
			if tc.mutate != nil {
				copy := *full
				tc.mutate(&copy)
				a = &copy
			}
			out, code := a.Apply(context.Background(), bindingTestPeer(), bindingTestEvent())
			if code != specconst.CodeAuthorizationDown || out != (BindingSyncOutcome{}) {
				t.Fatalf("缺权威未按依赖不可用收敛：%d %#v", code, out)
			}
		})
	}
}

// bindingRaceJournal 是线程安全的比较并推进源，模拟目录侧检查点。
// 每个 worker 使用独立游标，确认时按当前水位比较推进，陈旧确认不生效。
type bindingRaceJournal struct {
	mu       sync.Mutex
	position int64
	applied  map[int64]int
	confirms int
}

func (j *bindingRaceJournal) head() (int64, string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	from := j.position
	through := from + 1
	return from, strconv.FormatInt(from, 10) + ":" + strconv.FormatInt(through, 10)
}

func (j *bindingRaceJournal) confirm(from, through int64) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.position != from {
		return ErrState
	}
	j.position = through
	j.confirms++
	return nil
}

type bindingRaceSource struct{ journal *bindingRaceJournal }

func (s *bindingRaceSource) NextBindingReplay(context.Context) (BindingReplayItem, bool, error) {
	from, ref := s.journal.head()
	if from >= bindingTestItems {
		return BindingReplayItem{}, false, nil
	}
	return BindingReplayItem{AckRef: ref, Snapshot: BindingSnapshot{
		SubjectID: "subject", EmployeeID: "worker", Revision: from + 1,
		VerifiedUntil: bindingTestNow.Add(time.Minute),
	}}, true, nil
}

func (s *bindingRaceSource) ConfirmBindingReplay(_ context.Context, ref string) error {
	parts := splitAckRef(ref)
	from, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return err
	}
	through, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return err
	}
	return s.journal.confirm(from, through)
}

func splitAckRef(ref string) [2]string {
	for i := range ref {
		if ref[i] == ':' {
			return [2]string{ref[:i], ref[i+1:]}
		}
	}
	return [2]string{ref, ref}
}

type bindingRaceSink struct{ journal *bindingRaceJournal }

func (s *bindingRaceSink) SyncBinding(_ context.Context,
	in BindingSnapshot) (BindingReceipt, error) {
	s.journal.mu.Lock()
	s.journal.applied[in.Revision]++
	s.journal.mu.Unlock()
	return BindingReceipt{SourceRevision: in.Revision, VerifiedUntil: in.VerifiedUntil}, nil
}

// TestConcurrentBindingReplayUnderRace 用 compare-and-advance 覆盖并发重放。
// 断言水位单调、每个位置只确认一次、陈旧确认不推进检查点。
func TestConcurrentBindingReplayUnderRace(t *testing.T) {
	journal := &bindingRaceJournal{applied: make(map[int64]int)}
	var wg sync.WaitGroup
	errs := make(chan error, bindingTestWorkers)
	for i := 0; i < bindingTestWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := ReplayBindingBatch(context.Background(),
				&bindingRaceSource{journal: journal}, &bindingRaceSink{journal: journal},
				bindingTestItems)
			if err != nil && !errors.Is(err, ErrState) {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("并发重放出现非陈旧确认错误：%v", err)
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if journal.position != bindingTestItems || journal.confirms != bindingTestItems {
		t.Fatalf("检查点水位 %d 确认 %d，期望 %d/%d",
			journal.position, journal.confirms, bindingTestItems, bindingTestItems)
	}
	for position := int64(1); position <= bindingTestItems; position++ {
		t.Run("位置"+strconv.FormatInt(position, 10), func(t *testing.T) {
			if journal.applied[position] == 0 {
				t.Fatal("权威位置被跳过")
			}
		})
	}
}

// TestBindingSyncPinShape 核对专用证书 pin 与摘要长度口径一致。
func TestBindingSyncPinShape(t *testing.T) {
	cases := []struct {
		name, pin string
		want      int
	}{
		{"完整摘要", bindingTestPin, sha256.Size},
		{"截断摘要", bindingTestPin[:len(bindingTestPin)-2], sha256.Size - 1},
		{"非十六进制", "z" + bindingTestPin[1:], 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decoded, err := hex.DecodeString(tc.pin)
			if err != nil {
				decoded = nil
			}
			if len(decoded) != tc.want || BindingSyncPinBytes != sha256.Size {
				t.Fatalf("pin 长度 %d，期望 %d", len(decoded), tc.want)
			}
		})
	}
}
