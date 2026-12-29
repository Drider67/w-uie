package api

import (
	"github.com/abolfazl/w-ui/internal/standalone"
	"net/http"
)

// LocalServices owns the listeners for this panel process.
var LocalServices standalone.Manager

func (s *Server) handleStandalone(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPut {
		var cfg standalone.Config
		if !decode(w, r, &cfg) {
			return
		}
		if err := LocalServices.Save(cfg); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, LocalServices.View())
}
