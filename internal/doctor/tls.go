package doctor

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/agberohq/agbero/internal/core/alaye"
	"github.com/agberohq/agbero/internal/core/def"
)

func (r *Report) checkTLS(g *alaye.Global, hosts map[string]*alaye.Host, p Paths) {
	needsCerts := false
	tlsDisabled := 0
	for _, h := range hosts {
		if h == nil {
			continue
		}
		if h.TLS.Mode == def.ModeLocalNone {
			tlsDisabled++
			continue
		}
		if certModeNeedsFiles(h.TLS.Mode) {
			needsCerts = true
		}
	}
	if tlsDisabled > 0 {
		r.add("TLS", "Host TLS", Warn, fmt.Sprintf("%d host(s) have TLS disabled", tlsDisabled), "enable TLS for public hosts")
	} else if len(hosts) > 0 {
		r.add("TLS", "Host TLS", Pass, "all loaded hosts have TLS enabled", "")
	}

	if p.CertsDir == "" {
		if needsCerts {
			r.add("TLS", "Certificates", Warn, "certs directory is not configured", "set storage.certs_dir")
		}
		return
	}
	if _, err := os.Stat(p.CertsDir); err != nil {
		if needsCerts {
			r.add("TLS", "Certificates", Warn, p.CertsDir+": "+err.Error(), "create the certs directory and issue certificates")
		} else {
			r.add("TLS", "Certificates", Info, p.CertsDir+": not present", "")
		}
		return
	}

	var (
		count     int
		earliest  time.Time
		expired   int
		soon      int
		parseErrs int
	)
	_ = filepath.WalkDir(p.CertsDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() == 0 || fi.Size() > 2<<20 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for {
			var block *pem.Block
			block, data = pem.Decode(data)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				parseErrs++
				continue
			}
			count++
			if cert.NotAfter.Before(time.Now()) {
				expired++
			} else if time.Until(cert.NotAfter) < 30*24*time.Hour {
				soon++
			}
			if earliest.IsZero() || cert.NotAfter.Before(earliest) {
				earliest = cert.NotAfter
			}
		}
		return nil
	})

	if count == 0 {
		if needsCerts {
			r.add("TLS", "Certificates", Warn, "no PEM certificates found in "+p.CertsDir, "issue certificates or check letsencrypt/local mode")
		} else {
			r.add("TLS", "Certificates", Info, "no certificates in "+p.CertsDir, "")
		}
		if parseErrs > 0 {
			r.add("TLS", "Certificate parsing", Warn, fmt.Sprintf("%d certificate block(s) could not be parsed", parseErrs), "check the malformed PEM files")
		}
		return
	}

	detail := fmt.Sprintf("%d certificate(s); earliest expires %s", count, earliest.Format("2006-01-02 15:04 MST"))
	status := Pass
	fix := ""
	switch {
	case expired > 0:
		status, fix = Fail, fmt.Sprintf("%d certificate(s) have expired", expired)
	case soon > 0:
		status, fix = Warn, fmt.Sprintf("%d certificate(s) expire within 30 days", soon)
	}
	r.add("TLS", "Certificates", status, detail, fix)
	if parseErrs > 0 {
		r.add("TLS", "Certificate parsing", Warn, fmt.Sprintf("%d certificate block(s) could not be parsed", parseErrs), "check the malformed PEM files")
	}
	if g.LetsEncrypt.Enabled.Active() {
		r.add("TLS", "ACME", Info, "Let's Encrypt is enabled; certificate renewal is handled by Agbero", "")
	}
}
