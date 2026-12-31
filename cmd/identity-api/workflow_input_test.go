package main

import (
	"database/sql"
	"flag"
	"os"
	"testing"
)

func TestWorkflowInputModeIsolation(t *testing.T) {
	cases := []struct {
		name, addr string
		args       []string
		want       bool
	}{
		{"仅回环", "127.0.0.1:8083", nil, true},
		{"明确私网", "10.0.0.10:8083", nil, true},
		{"明确IPv6", "[fd00::1]:8083", nil, true},
		{"通配地址", "0.0.0.0:8083", nil, false},
		{"公开地址", "1.1.1.1:8083", nil, false},
		{"域名", "localhost:8083", nil, false},
		{"登录模式冲突", "127.0.0.1:8083", []string{"--enable-local-password-login"}, false},
		{"额外参数", "127.0.0.1:8083", []string{"unexpected"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := flag.NewFlagSet("input", flag.ContinueOnError)
			f.Bool("workflow-input-identity", false, "")
			f.Bool("enable-local-password-login", false, "")
			if err := f.Parse(append([]string{"--workflow-input-identity"}, tc.args...)); err != nil {
				t.Fatal(err)
			}
			if err := validateWorkflowInputMode(f, tc.addr); (err == nil) != tc.want {
				t.Fatalf("unexpected validation result: %v", err)
			}
		})
	}
}

func TestWorkflowInputDatabasePreflight(t *testing.T) {
	cases := []struct {
		name, key string
		want      bool
	}{
		{"专用读角色", "IDENTITY_INPUT_TEST_READER_DSN", true},
		{"登记角色不能启动", "IDENTITY_INPUT_TEST_WRITER_DSN", false},
		{"候选迁移缺失", "IDENTITY_INPUT_TEST_UNMIGRATED_DSN", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dsn := os.Getenv(tc.key)
			if dsn == "" {
				t.Skip("requires isolated PostgreSQL fixture")
			}
			db, err := sql.Open("pgx", dsn)
			if err != nil {
				t.Fatal("cannot configure test database")
			}
			defer db.Close()
			// 独立连通性断言，防止把数据库没启动当作拒绝用例通过。
			if err := db.PingContext(t.Context()); err != nil {
				t.Fatal("test database unavailable")
			}
			if err := checkWorkflowInputDatabase(t.Context(), db); (err == nil) != tc.want {
				t.Fatalf("unexpected preflight result: %v", err)
			}
		})
	}
}
