package pgstore

import (
	"context"
	"database/sql"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

// BindingManagement 调用受信绑定登记与解绑事务，不直接生成目录成员事实。
// 登记回执按环境、租户、审计主体和幂等键隔离；解绑独立保存命令回执。
type BindingManagement struct {
	DB *sql.DB
}

var _ identity.BindingManagementBackend = (*BindingManagement)(nil)

func (s *BindingManagement) CreateBinding(ctx context.Context, in identity.CreateBindingInput) (identity.BindingResult, error) {
	if s == nil || s.DB == nil {
		return identity.BindingResult{}, identity.ErrPolicyUnavailable
	}
	id := managedBindingID(in.TenantID, in.EnvironmentRef, in.Actor, in.Key)
	var receiptID string
	// registered 是登记回执，不代表目录事实仍有效，也不是登录许可。
	const query = `SELECT identity_auth.create_managed_binding($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`
	err := s.DB.QueryRowContext(ctx, query, id, in.TenantID, in.EmployeeID, in.EnvironmentRef,
		in.ConnectionID, in.Provider, in.ProviderTenantID, in.ProviderAppID, in.ProviderSubjectID,
		in.EvidenceRef, in.Actor, in.Reason, in.Key).Scan(&receiptID)
	if err != nil {
		return identity.BindingResult{}, mapAccountError(err)
	}
	return identity.BindingResult{BindingID: receiptID, Status: "registered"}, nil
}

func (s *BindingManagement) DeleteBinding(ctx context.Context, in identity.DeleteBindingInput) (identity.BindingResult, error) {
	if s == nil || s.DB == nil {
		return identity.BindingResult{}, identity.ErrPolicyUnavailable
	}
	_, err := s.DB.ExecContext(ctx, `SELECT identity_auth.unlink_managed_binding($1,$2,$3,$4,$5,$6,$7)`,
		in.BindingID, in.TenantID, in.EnvironmentRef, in.ConnectionID, in.Actor, in.Reason, in.Key)
	if err != nil {
		return identity.BindingResult{}, mapAccountError(err)
	}
	return identity.BindingResult{BindingID: in.BindingID, Status: "unlinked"}, nil
}

func managedBindingID(parts ...string) string {
	return "bnd_" + deterministicID(parts...)
}
