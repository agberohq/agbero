package helper

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/olekukonko/ll"
)

// The service skips a host file it cannot use, so validate has to fail on one
// instead of reporting that the configuration is valid.
func TestConfigurationValidate_FailsOnBadHostFile(t *testing.T) {
	const good = `domains = ["ok.localhost"]
route "/" {
  backend {
    server { address = "http://127.0.0.1:3000" }
  }
}
`
	tests := []struct {
		name, host string
		wantErr    bool
	}{
		{"valid", good, false},
		{"syntax error", "domains = [\"x.localhost\"\nroute {", true},
		{"no domains", `route "/" {
  backend {
    server { address = "http://127.0.0.1:3000" }
  }
}
`, true},
		{"no route", `domains = ["x.localhost"]`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			hosts := filepath.Join(dir, "hosts.d")
			if err := os.Mkdir(hosts, 0o755); err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(dir, "agbero.hcl")
			global := fmt.Sprintf("version = 1\nbind {\n  http = [\":8080\"]\n}\nstorage {\n  hosts_dir = %q\n  data_dir = %q\n}\n", hosts, filepath.Join(dir, "data"))
			for path, content := range map[string]string{config: global, filepath.Join(hosts, "site.hcl"): tt.host} {
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			c := &Configuration{p: &Helper{Logger: ll.New("test").Disable()}}
			if err := c.Validate(config); (err != nil) != tt.wantErr {
				t.Errorf("err = %v, want error: %v", err, tt.wantErr)
			}
		})
	}
}
