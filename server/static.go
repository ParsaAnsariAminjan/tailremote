package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// staticHandler serves the browser viewer (the repo's web/ directory):
//
//	/            -> remote.html (the "enter an ID" page)
//	/index.html  -> the viewer itself
//	/display/*   -> the viewer (client-side route used by app.js)
//	anything else -> the file with that name, if it exists
//
// Directory listings and dotfiles are never served.
func (s *server) staticHandler() http.Handler {
	files := http.FileServer(fileOnlyFS{http.Dir(s.cfg.WebDir)})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeErr(w, http.StatusMethodNotAllowed, "method-not-allowed", "GET only")
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		switch p := r.URL.Path; {
		case p == "/":
			s.serveWebFile(w, r, "remote.html")
		case p == "/index.html" || strings.HasPrefix(p, "/display/"):
			s.serveWebFile(w, r, "index.html")
		default:
			files.ServeHTTP(w, r)
		}
	})
}

// serveWebFile serves one file without the redirect that http.ServeFile and
// http.FileServer apply to ".../index.html" (which would loop with "/").
func (s *server) serveWebFile(w http.ResponseWriter, r *http.Request, name string) {
	f, err := os.Open(filepath.Join(s.cfg.WebDir, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, name, st.ModTime(), f)
}

// fileOnlyFS hides directories and dotfiles from http.FileServer.
type fileOnlyFS struct{ http.FileSystem }

func (fs fileOnlyFS) Open(name string) (http.File, error) {
	if strings.Contains(name, "/.") {
		return nil, os.ErrNotExist
	}
	f, err := fs.FileSystem.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || st.IsDir() {
		f.Close()
		return nil, os.ErrNotExist
	}
	return f, nil
}
