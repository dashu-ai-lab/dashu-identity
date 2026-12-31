package pgstore

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashu-ai-lab/dashu-identity/internal/identity"
)

func checkWorkflowCredential(t *testing.T, a *workflowIssueAuthority,
	scope identity.WorkflowNodeScope, original identity.WorkflowDelegation) {
	t.Helper()
	writerDB := workflowIssueTestDB(t, "IDENTITY_WORKFLOW_EXCHANGE_TEST_DSN")
	readerDB := workflowIssueTestDB(t, "IDENTITY_WORKFLOW_VERIFY_TEST_DSN")
	var recoveryKey [32]byte
	if _, err := rand.Read(recoveryKey[:]); err != nil {
		t.Fatal(err)
	}
	defer clear(recoveryKey[:])
	writer, err := NewWorkflowCredentials(writerDB, recoveryKey[:], 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewWorkflowCredentials(readerDB, recoveryKey[:], 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewWorkflowDelegationReads(readerDB)
	if err != nil {
		t.Fatal(err)
	}
	x := workflowCredentialTestExchange(t, d, a, writer)
	ctx := context.Background()
	b := original.Binding
	b.Phase, b.Authorization = "", ""
	const key = "stable-workflow-exchange-01"
	first := concurrentWorkflowExchange(t, x, scope, original.Ref, b, key)
	if first.ExpiresAt.After(original.ExpiresAt) || first.Delegation != original.Ref {
		t.Fatal("兑换超出原委托")
	}
	changed, err := x.Exchange(ctx, scope, original.Ref, key+"-other", b)
	if !errors.Is(err, identity.ErrWorkflowDelegationConflict) || changed.Token != "" {
		t.Fatalf("换键后意外兑换：%v", err)
	}
	// 模拟上次响应丢失且副本挂载错误密钥。原键不能把失败转换成新签发。
	var another [32]byte
	other, err := NewWorkflowCredentials(writerDB, another[:], 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	bad := workflowCredentialTestExchange(t, d, a, other)
	changed, err = bad.Exchange(ctx, scope, original.Ref, key, b)
	if !errors.Is(err, identity.ErrWorkflowNodeUnavailable) || changed.Token != "" {
		t.Fatalf("密钥不符后意外恢复：%v", err)
	}
	recovered, err := x.Exchange(ctx, scope, original.Ref, key, b)
	if err != nil || recovered != first {
		t.Fatalf("按原键恢复未返回最初的期限和凭据：%v", err)
	}
	checkWorkflowCredentialVerification(t, d, reader, a, scope, b, first)
	checkWorkflowCredentialRoles(t, reader)
}

func workflowCredentialTestExchange(t *testing.T, r identity.WorkflowDelegationReader,
	a *workflowIssueAuthority, w identity.WorkflowCredentialWriter) *identity.WorkflowCredentialExchange {
	t.Helper()
	admission, err := identity.NewWorkflowExchangeAdmission(r, a)
	if err != nil {
		t.Fatal(err)
	}
	out, err := identity.NewWorkflowCredentialExchange(admission, w)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func concurrentWorkflowExchange(t *testing.T, x *identity.WorkflowCredentialExchange,
	scope identity.WorkflowNodeScope, ref string, b identity.WorkflowNodeBinding,
	key string) identity.WorkflowCredentialReceipt {
	t.Helper()
	var got [8]identity.WorkflowCredentialReceipt
	var errs [8]error
	var wg sync.WaitGroup
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = x.Exchange(context.Background(), scope, ref, key, b)
		}()
	}
	wg.Wait()
	for i, c := range got {
		if errs[i] != nil || c != got[0] || !strings.HasPrefix(c.Token, "wft1.") {
			t.Fatalf("并发未收敛至相同兑换回执：%v", errs[i])
		}
	}
	return got[0]
}

func checkWorkflowCredentialVerification(t *testing.T, d identity.WorkflowDelegationReader,
	r identity.WorkflowCredentialReader, a *workflowIssueAuthority, scope identity.WorkflowNodeScope,
	b identity.WorkflowNodeBinding, c identity.WorkflowCredentialReceipt) {
	t.Helper()
	v, err := identity.NewWorkflowCredentialVerification(d, r, a)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []string{"current", "bad-secret", "wrong-id", "wrong-audience", "wrong-epoch", "revoked"} {
		t.Run(tc, func(t *testing.T) {
			s, binding, token, id := scope, b, c.Token, c.ID
			switch tc {
			case "bad-secret":
				token += "x"
			case "wrong-id":
				id = "wrong-credential"
			case "wrong-audience":
				s.Audience = "other-gateway"
			case "wrong-epoch":
				binding.Epoch = "1"
			case "revoked":
				a.deny = true
			}
			defer func() { a.deny = false }()
			proof, err := v.Verify(context.Background(), s, c.Delegation, id, token, binding)
			if tc == "current" {
				if err != nil || proof.Phase != identity.WorkflowNodeVerify ||
					proof.Holder != scope.Holder {
					t.Fatalf("核验未取得最新持有者证据：%v", err)
				}
			} else if !errors.Is(err, identity.ErrWorkflowNodeDenied) ||
				proof != (identity.WorkflowNodeEvidence{}) {
				t.Fatalf("核验错误分类或泄露部分证据：%v", err)
			}
		})
	}
}

func checkWorkflowCredentialRoles(t *testing.T, reader *WorkflowCredentials) {
	t.Helper()
	const table = "public.identity_workflow_credential_exchanges"
	const q = `SELECT has_column_privilege($1,'command_digest','SELECT'), has_table_privilege($1,'INSERT')`
	var command, insert bool
	if err := reader.db.QueryRow(q, table).Scan(&command, &insert); err != nil || command || insert {
		t.Fatalf("凭据核验角色权限越界：%v", err)
	}
}
