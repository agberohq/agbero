package helper

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
	"github.com/agberohq/agbero/internal/doctor"
	"github.com/agberohq/agbero/internal/hub/discovery"
	"github.com/agberohq/agbero/internal/pkg/ui"
	"github.com/agberohq/agbero/internal/scan"
)

type Doctor struct {
	p *Helper
}

func (d *Doctor) Run(configPath string, opts doctor.Options, jsonOut bool) bool {
	global, err := LoadGlobal(configPath)
	if err != nil {
		opts.LoadError = err
	}

	var hosts map[string]*alaye.Host
	if global != nil {
		hm := discovery.NewHost(global.Storage.HostsDir, discovery.WithLogger(d.p.Logger))
		hosts, err = hm.LoadCanonicalByDomain()
		if err != nil {
			opts.HostError = err
		}
	}

	paths := doctor.Paths{
		ConfigFile: configPath,
		Home:       filepath.Dir(configPath),
	}
	if global != nil {
		dataDir := global.Storage.DataDir.Path()
		paths.DataDir = dataDir
		paths.CertsDir = global.Storage.CertsDir.Path()
		paths.HostsDir = global.Storage.HostsDir.Path()
		paths.WorkDir = global.Storage.WorkDir.Path()
		paths.LogFile = scan.LogPath(global, dataDir)
		paths.KeeperPassphraseFile = global.Security.Keeper.PassphraseFile
		paths.KeeperDB = filepath.Join(dataDir, "keeper.db")
		paths.PIDFile = filepath.Join(dataDir, def.DefaultPIDName)
		paths.LockFile = filepath.Join(dataDir, def.DefaultAuthorityLockName)
	}

	report := doctor.Run(global, hosts, paths, opts)
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return report.Failed()
	}

	u := ui.New()
	u.Render(func() {
		u.SectionHeader("Doctor")
		u.KeyValue("Config", configPath)
		if global != nil {
			u.KeyValue("Hosts", fmt.Sprintf("%d", len(hosts)))
		}
		rows := make([][]string, 0, len(report.Checks))
		for _, check := range report.Checks {
			detail := check.Detail
			fix := check.Fix
			if !opts.Verbose {
				detail = cutText(detail, 100)
				fix = cutText(fix, 70)
			}
			rows = append(rows, []string{string(check.Status), check.Area, check.Name, detail, fix})
		}
		u.Table([]string{"Status", "Area", "Check", "Detail", "Fix"}, rows)

		pass, warn, fail, info := report.Counts()
		summary := fmt.Sprintf("%d pass · %d warn · %d fail · %d info", pass, warn, fail, info)
		u.Blank()
		switch {
		case fail > 0:
			u.ErrorLine(summary)
		case warn > 0:
			u.WarnLine(summary)
		default:
			u.SuccessLine(summary)
		}
		if fail == 0 && warn == 0 {
			u.InfoLine("No blocking issues were found.")
		}
	})
	return report.Failed()
}

func cutText(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= n || n <= 0 {
		return s
	}
	return s[:n-1] + "…"
}
