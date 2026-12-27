package operation

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/agberohq/agbero/internal/core/def"
)

func cspHash(src string) string {
	sum := sha256.Sum256([]byte(src))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func TestAdminCSPAllowsOnlyKnownInlineScripts(t *testing.T) {
	scriptSrc := regexp.MustCompile(`script-src[^;]*`).FindString(def.AdminCSPHeader)
	if strings.Contains(scriptSrc, "'unsafe-inline'") {
		t.Fatal("script-src allows arbitrary inline scripts")
	}

	index, err := fs.ReadFile(adminFS, "admin/index.html")
	if err != nil {
		t.Fatal(err)
	}
	inline := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllStringSubmatch(string(index), -1)
	if len(inline) != 1 || cspHash(inline[0][1]) != def.AdminCSPBootHash {
		t.Fatalf("index.html inline script changed; set def.AdminCSPBootHash to %s", cspHash(inline[0][1]))
	}
	if cspHash("event.stopPropagation()") != def.AdminCSPStopClickHash {
		t.Fatalf("set def.AdminCSPStopClickHash to %s", cspHash("event.stopPropagation()"))
	}

	handler := regexp.MustCompile(`\son[a-z]+="([^"]*)"`)
	err = fs.WalkDir(adminFS, "admin", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(path, "admin/lib/") {
			return err
		}
		if !strings.HasSuffix(path, ".js") && !strings.HasSuffix(path, ".html") {
			return nil
		}
		src, err := fs.ReadFile(adminFS, path)
		if err != nil {
			return err
		}
		for _, m := range handler.FindAllStringSubmatch(string(src), -1) {
			if m[1] != "event.stopPropagation()" {
				t.Errorf("%s: inline handler %q is blocked by the CSP; use a listener", path, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Log lines hold visitor-supplied text. Neither the text nor the search term may
// reach the page as markup.
func TestLogHighlightEscapesMarkup(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	utils, err := filepath.Abs("admin/js/utils.js")
	if err != nil {
		t.Fatal(err)
	}
	script := `import { readFileSync } from 'node:fs';
const src = readFileSync(` + "`" + utils + "`" + `, 'utf8');
const { highlightHTML } = await import('data:text/javascript;base64,' + Buffer.from(src).toString('base64'));
const line = '{"path":"/<img src=x onerror=alert(1)>","remote":"203.0.113.7"}';
for (const term of ['', '203', 'img', '<img', 'x onerror', '(', '"']) {
  const html = highlightHTML(line, term);
  if (/<(?!\/?mark\b)/.test(html)) throw new Error(JSON.stringify(term) + ': ' + html);
}
if (!highlightHTML('a 203 b', '203').includes('>203</mark>')) throw new Error('match not highlighted');`
	if out, err := exec.Command(node, "--input-type=module", "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
