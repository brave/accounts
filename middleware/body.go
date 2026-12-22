package middleware

import (
	"bytes"
	"errors"
	"io"
	"net/http"

	"github.com/brave/accounts/util"
)

const maxRequestBodySize = 512 * 1024

// BufferBodyMiddleware reads the entire request body before passing the
// request on, so that subsequent middlewares/handlers do not process
// headers until the full request has been received.
func BufferBodyMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body == nil || r.Body == http.NoBody {
				next.ServeHTTP(w, r)
				return
			}

			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBodySize))
			if err != nil {
				var maxBytesErr *http.MaxBytesError
				if errors.As(err, &maxBytesErr) {
					util.RenderErrorResponse(w, r, http.StatusRequestEntityTooLarge, util.ErrRequestBodyTooLarge)
					return
				}
				util.RenderErrorResponse(w, r, http.StatusBadRequest, err)
				return
			}
			//nolint:errcheck
			r.Body.Close()

			r.Body = io.NopCloser(bytes.NewReader(body))
			next.ServeHTTP(w, r)
		})
	}
}
