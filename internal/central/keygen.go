package central

import (
	"net/http"

	"xraynexus/internal/share"
)

func keygen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind string `json:"kind"`
	}
	if !decode(w, r, &req) {
		return
	}
	generated, err := share.Generate(req.Kind)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	reply(w, 200, generated)
}
