package web

import (
	_ "embed"
	"html/template"
	"mime"
	"regexp"
	"sync"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/olekukonko/mappo"

	"github.com/agberohq/agbero/internal/core/def"
)

const (
	baseDecimalFormat = 10
	hexDecimalFormat  = 16
)

const (
	dynamicGzMaxCacheSize = 512 * def.WebDynamicGzMinBytes
	dynamicGzMinSize      = def.WebDynamicGzMinBytes
	dynamicGzTTL          = 60 * time.Second
	gzCacheTTL            = 60 * time.Second
	phpTimeout            = 30 * time.Second
)

var (
	mimeCache sync.Map
)

//go:embed html/dir.html
var webDirHTML string

//go:embed html/md.html
var mdPageHTML string

//go:embed html/md_browse.html
var mdBrowseHTML string

var (
	dirTmpl        = template.Must(template.New("dir").Parse(webDirHTML))
	dynamicGzCache = mappo.NewCache(mappo.CacheOptions{MaximumSize: 256})
	fingerprintRe  = regexp.MustCompile(`(?i)(?:[._-])[a-f0-9]{8,}(?:[._-])`)

	gzExistsCache = mappo.NewCache(mappo.CacheOptions{
		MaximumSize: def.CacheMax,
	})

	gzWriterPool = sync.Pool{
		New: func() any {
			w, _ := gzip.NewWriterLevel(nil, gzip.BestSpeed)
			return w
		},
	}

	mdBrowseTmpl = template.Must(template.New("md-browse").Parse(mdBrowseHTML))

	mdPageTmpl = template.Must(template.New("md").Parse(mdPageHTML))
)

var compressibleMIME = []string{
	"text/",
	"application/javascript",
	"application/json",
	"application/xml",
	"application/xhtml+xml",
	"application/wasm",
	"image/svg+xml",
}

var markdownExts = map[string]bool{
	".md":       true,
	".markdown": true,
	".mdown":    true,
	".mkd":      true,
}

// dangerousPHPHeaders has been replaced by def.DangerousFastCGIHeaders.
// See internal/core/def/fastcgi.go.

type dirItem struct {
	Name    string
	IsDir   bool
	Size    string
	ModTime string
	URL     string
	Ext     string
	MIME    string
}

type crumb struct {
	Name string
	Href string
}

type dynamicGzEntry struct {
	data    []byte
	modTime time.Time
	size    int64
}

func init() {
	types := map[string]string{
		// Text / markup
		".html": "text/html; charset=utf-8",
		".css":  "text/css; charset=utf-8",
		".js":   "application/javascript; charset=utf-8",
		".mjs":  "text/javascript; charset=utf-8",
		".json": "application/json; charset=utf-8",
		".xml":  "text/xml; charset=utf-8",
		".txt":  "text/plain; charset=utf-8",
		".csv":  "text/csv; charset=utf-8",
		".md":   "text/markdown",
		// Images
		".svg":  "image/svg+xml",
		".png":  "image/png",
		".jpg":  "image/jpeg",
		".jpeg": "image/jpeg",
		".gif":  "image/gif",
		".webp": "image/webp",
		".avif": "image/avif",
		".ico":  "image/x-icon",
		// Fonts
		".woff":  "font/woff",
		".woff2": "font/woff2",
		// Application
		".wasm":        "application/wasm",
		".pdf":         "application/pdf",
		".zip":         "application/zip",
		".webmanifest": "application/manifest+json",
		// Video — CDN large-file support
		".mp4":  "video/mp4",
		".webm": "video/webm",
		".ogg":  "video/ogg",
		".avi":  "video/x-msvideo",
		".mov":  "video/quicktime",
		".mkv":  "video/x-matroska",
		// Audio — CDN large-file support
		".mp3":  "audio/mpeg",
		".flac": "audio/flac",
		".aac":  "audio/aac",
		".wav":  "audio/wav",
		".opus": "audio/ogg",
	}

	for ext, mimeType := range types {
		_ = mime.AddExtensionType(ext, mimeType)
	}
}

type chromaPreWrapper struct{}

func (chromaPreWrapper) End(code bool) string {
	if code {
		return `</code></pre>`
	}
	return `</pre>`
}

func (chromaPreWrapper) Start(code bool, _ string) string {
	if code {
		return `<pre class="chroma"><code>`
	}
	return `<pre class="chroma">`
}
