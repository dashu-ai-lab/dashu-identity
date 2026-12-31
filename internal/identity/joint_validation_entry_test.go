package identity

import (
	"testing"

	"github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst"
)

// 8.2 的领域用例只覆盖可重复联调入口的机制层不变量与反例，不联库、不发真实请求。

// jointValidReport 构造字段齐全、六类边界齐全的模拟级报告，便于逐项注入反例。
func jointValidReport() JointEvidenceReport {
	return JointEvidenceReport{
		Level: JointLevelSimulation, SimulatedOnly: true, Blocked: true, BlockersRecorded: true,
		CoveredCases: JointBoundaryCases(),
		Environment:  true, CandidateVersion: true, RegisteredIDs: true, StepReceipts: true,
		ExpectedActual: true, SideEffectAssertions: true, CleanupRecorded: true,
	}
}

// TestValidateJointEnvironment 覆盖隔离环境与条件就绪反例。
func TestValidateJointEnvironment(t *testing.T) {
	cases := []struct {
		name string
		env  JointEnvironment
		want int
	}{
		{"隔离环境且条件齐备", JointEnvironment{Isolated: true, ScopeID: "joint-scope",
			RequiredConditions: 5, ReadyConditions: 5}, specconst.CodeSuccess},
		{"常驻正式环境", JointEnvironment{Isolated: true, ScopeID: "s",
			SharedOrProduction: true, RequiredConditions: 5, ReadyConditions: 5}, specconst.CodeForbidden},
		{"候选提级", JointEnvironment{Isolated: true, ScopeID: "s",
			CandidateGateOpen: true, RequiredConditions: 5, ReadyConditions: 5}, specconst.CodeForbidden},
		{"配置含密钥明文", JointEnvironment{Isolated: true, ScopeID: "s",
			SecretValueInConfig: true, RequiredConditions: 5, ReadyConditions: 5}, specconst.CodeForbidden},
		{"非隔离环境", JointEnvironment{ScopeID: "s",
			RequiredConditions: 5, ReadyConditions: 5}, specconst.CodeInvalidParameter},
		{"缺专用范围标识", JointEnvironment{Isolated: true,
			RequiredConditions: 5, ReadyConditions: 5}, specconst.CodeInvalidParameter},
		{"条件不齐", JointEnvironment{Isolated: true, ScopeID: "s",
			RequiredConditions: 5, ReadyConditions: 4}, specconst.CodeInvalidParameter},
		{"未声明条件数", JointEnvironment{Isolated: true, ScopeID: "s"}, specconst.CodeInvalidParameter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateJointEnvironment(tc.env); got != tc.want {
				t.Fatalf("环境判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// jointValidStage 构造注册步骤的合规基线，便于逐项注入反例。
func jointValidStage() JointStageResult {
	return JointStageResult{
		Stage: JointStageRegister, Order: 2, ExpectedOrder: 2, RegistrationStage: true,
		FormalManagementInterface: true, ReadbackActualID: true, ReadbackState: true,
		RealSuccessReceipt: true, IdempotencyKey: "joint-key",
	}
}

// TestValidateJointStage 覆盖阶段顺序、正式接口回读、真实回执与阻塞登记反例。
func TestValidateJointStage(t *testing.T) {
	cases := []struct {
		name   string
		change func(*JointStageResult)
		want   int
	}{
		{"正式接口注册并回读", nil, specconst.CodeSuccess},
		{"前置补齐等待真实回执", func(s *JointStageResult) {
			s.Stage, s.Order, s.ExpectedOrder = JointStagePrerequisite, 4, 4
			s.RegistrationStage, s.PrerequisiteStage = false, true
		}, specconst.CodeSuccess},
		{"精确登记阻塞", func(s *JointStageResult) {
			s.Blocked, s.Blocker = true, "缺 IDENTITY_JOINT_POSTGRES_DSN"
			s.RealSuccessReceipt, s.ReadbackActualID, s.ReadbackState = false, false, false
		}, specconst.CodeSuccess},
		{"阶段顺序错乱", func(s *JointStageResult) { s.Order = 3 }, specconst.CodeStateConflict},
		{"未登记阶段", func(s *JointStageResult) { s.Stage = "candidate_web" }, specconst.CodeStateConflict},
		{"直写业务表", func(s *JointStageResult) { s.DirectTableWrite = true }, specconst.CodeInvalidStructure},
		{"固定成功响应", func(s *JointStageResult) { s.FixedSuccessResponse = true }, specconst.CodeInvalidStructure},
		{"跳过前置流程", func(s *JointStageResult) { s.SkippedPrerequisite = true }, specconst.CodeInvalidStructure},
		{"无条件重复创建", func(s *JointStageResult) { s.UnconditionalRecreate = true }, specconst.CodeStateConflict},
		{"结果未知自动重发", func(s *JointStageResult) { s.UnknownResultRetried = true }, specconst.CodeStateConflict},
		{"注册未走正式接口", func(s *JointStageResult) { s.FormalManagementInterface = false },
			specconst.CodeMissingParameter},
		{"注册未回读实际标识", func(s *JointStageResult) { s.ReadbackActualID = false }, specconst.CodeMissingParameter},
		{"注册未回读状态", func(s *JointStageResult) { s.ReadbackState = false }, specconst.CodeMissingParameter},
		{"注册缺幂等键", func(s *JointStageResult) { s.IdempotencyKey = "" }, specconst.CodeMissingParameter},
		{"前置缺真实回执", func(s *JointStageResult) {
			s.RegistrationStage, s.PrerequisiteStage = false, true
			s.Stage, s.Order, s.ExpectedOrder = JointStagePrerequisite, 4, 4
			s.RealSuccessReceipt = false
		}, specconst.CodeMissingParameter},
		{"阻塞未精确登记", func(s *JointStageResult) {
			s.Blocked, s.RealSuccessReceipt = true, false
			s.ReadbackActualID, s.ReadbackState = false, false
		}, specconst.CodeStateConflict},
		{"阻塞却宣称真实回执", func(s *JointStageResult) {
			s.Blocked, s.Blocker = true, "缺隔离环境"
			s.ReadbackActualID, s.ReadbackState = false, false
		}, specconst.CodeStateConflict},
		{"阻塞却宣称实际标识", func(s *JointStageResult) {
			s.Blocked, s.Blocker, s.RealSuccessReceipt = true, "缺隔离环境", false
		}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stage := jointValidStage()
			if tc.change != nil {
				tc.change(&stage)
			}
			if got := ValidateJointStage(stage); got != tc.want {
				t.Fatalf("阶段判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateJointEvidenceReport 覆盖四级误标、报告字段与门禁提级反例。
func TestValidateJointEvidenceReport(t *testing.T) {
	cases := []struct {
		name   string
		change func(*JointEvidenceReport)
		want   int
	}{
		{"模拟级且阻塞精确登记", nil, specconst.CodeSuccess},
		{"隔离端到端真实闭环", func(r *JointEvidenceReport) {
			r.Level, r.SimulatedOnly, r.Blocked = JointLevelIsolated, false, false
			r.RealComponents, r.IsolatedEndToEnd = true, true
		}, specconst.CodeSuccess},
		{"门禁提级", func(r *JointEvidenceReport) { r.GatePromoted = true }, specconst.CodeForbidden},
		{"报告含密钥明文", func(r *JointEvidenceReport) { r.SecretPlaintext = true }, specconst.CodeForbidden},
		{"未登记证据等级", func(r *JointEvidenceReport) { r.Level = "release" }, specconst.CodeInvalidParameter},
		{"缺边界用例", func(r *JointEvidenceReport) { r.CoveredCases = r.CoveredCases[:5] },
			specconst.CodeMissingParameter},
		{"缺环境登记", func(r *JointEvidenceReport) { r.Environment = false }, specconst.CodeMissingParameter},
		{"缺候选版本", func(r *JointEvidenceReport) { r.CandidateVersion = false }, specconst.CodeMissingParameter},
		{"缺注册标识", func(r *JointEvidenceReport) { r.RegisteredIDs = false }, specconst.CodeMissingParameter},
		{"缺步骤回执", func(r *JointEvidenceReport) { r.StepReceipts = false }, specconst.CodeMissingParameter},
		{"缺预期实际对照", func(r *JointEvidenceReport) { r.ExpectedActual = false }, specconst.CodeMissingParameter},
		{"缺拒绝副作用断言", func(r *JointEvidenceReport) { r.SideEffectAssertions = false },
			specconst.CodeMissingParameter},
		{"缺清理结果", func(r *JointEvidenceReport) { r.CleanupRecorded = false }, specconst.CodeMissingParameter},
		{"模拟级冒充真实组件集成", func(r *JointEvidenceReport) { r.RealComponents = true },
			specconst.CodeStateConflict},
		{"模拟级冒充隔离端到端", func(r *JointEvidenceReport) { r.IsolatedEndToEnd = true },
			specconst.CodeStateConflict},
		{"模拟级冒充正式验收", func(r *JointEvidenceReport) { r.FormalAcceptance = true },
			specconst.CodeStateConflict},
		{"仅夹具冒充正式验收", func(r *JointEvidenceReport) {
			r.Level, r.FormalAcceptance = JointLevelFormal, true
		}, specconst.CodeStateConflict},
		{"阻塞未登记", func(r *JointEvidenceReport) { r.BlockersRecorded = false }, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := jointValidReport()
			if tc.change != nil {
				tc.change(&report)
			}
			if got := ValidateJointEvidenceReport(report); got != tc.want {
				t.Fatalf("报告判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateJointCleanup 覆盖资源回收与证据保留反例。
func TestValidateJointCleanup(t *testing.T) {
	cases := []struct {
		name    string
		cleanup JointCleanupResult
		want    int
	}{
		{"回收资源并保留证据", JointCleanupResult{ResourcesRecycled: true, EvidenceRetained: true},
			specconst.CodeSuccess},
		{"密钥明文进收尾", JointCleanupResult{ResourcesRecycled: true, EvidenceRetained: true,
			SecretPlaintext: true}, specconst.CodeForbidden},
		{"结果未知自动重发", JointCleanupResult{ResourcesRecycled: true, EvidenceRetained: true,
			UnknownResultRetried: true}, specconst.CodeForbidden},
		{"未回收资源", JointCleanupResult{EvidenceRetained: true}, specconst.CodeStateConflict},
		{"未保留证据", JointCleanupResult{ResourcesRecycled: true}, specconst.CodeStateConflict},
		{"遗留资源", JointCleanupResult{ResourcesRecycled: true, EvidenceRetained: true,
			LeftoverResources: true}, specconst.CodeStateConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateJointCleanup(tc.cleanup); got != tc.want {
				t.Fatalf("收尾判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestValidateJointRedaction 覆盖凭据明文字段进入报告的拒绝口径。
func TestValidateJointRedaction(t *testing.T) {
	cases := []struct {
		name   string
		fields []string
		want   int
	}{
		{"仅来源变量名", []string{"IDENTITY_JOINT_ADMIN_CREDENTIAL_REF", "registered_ids"}, specconst.CodeSuccess},
		{"密码明文", []string{"password"}, specconst.CodeForbidden},
		{"API 密钥明文", []string{"api_key"}, specconst.CodeForbidden},
		{"刷新令牌明文", []string{"refresh_token"}, specconst.CodeForbidden},
		{"证明原文", []string{"code_verifier"}, specconst.CodeForbidden},
		{"大小写变体", []string{"Token_Value"}, specconst.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidateJointRedaction(tc.fields); got != tc.want {
				t.Fatalf("脱敏判定 %d，期望 %d", got, tc.want)
			}
		})
	}
}

// TestJointValidationRegistries 断言登记表数量、唯一性与默认关闭边界。
func TestJointValidationRegistries(t *testing.T) {
	cases := []struct {
		name  string
		items []string
		want  int
	}{
		{"阶段", JointStages(), 8},
		{"证据等级", JointEvidenceLevels(), 4},
		{"边界用例", JointBoundaryCases(), 6},
		{"前置条件", JointConditions(), 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seen := make(map[string]bool)
			for _, item := range tc.items {
				if seen[item] {
					t.Fatalf("登记项重复：%s", item)
				}
				seen[item] = true
			}
			if len(tc.items) != tc.want {
				t.Fatalf("登记项 %d 个，期望 %d 个", len(tc.items), tc.want)
			}
		})
	}
	if JointStages()[0] != JointStagePrepare || JointStages()[7] != JointStageCleanup {
		t.Fatal("统一入口必须以环境准备开始、以收尾结束")
	}
	if JointEvidenceLevels()[3] != JointLevelFormal {
		t.Fatal("正式验收等级必须单列且不由入口自动提级")
	}
}
