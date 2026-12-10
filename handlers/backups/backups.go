package backups

import (
	"io"
	"net/http"
	"strconv"
	"sync"

	"go.laravel.com/web"

	"github.com/bgalush/snowys3/actions"
	"github.com/bgalush/snowys3/middleware"
)

const sqliteMediaType = "application/vnd.sqlite3"

// Index handles GET /snowy/api/v1/backups.
func Index(r *web.Request) *web.Response {
	page, err := actions.ListBackupsPage(r, actions.ExtractPageQuery(r.URL.Query()))
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(page)
}

// Store handles POST /snowy/api/v1/backups.
func Store(r *web.Request) *web.Response {
	info, err := actions.CreateBackup(r)
	if err != nil {
		return web.Fail(err)
	}
	middleware.SetAuditResource(r, "backup", info.Name)
	middleware.SetAuditRunID(r, info.RunID)

	return web.Created(info)
}

// Show handles GET /snowy/api/v1/backups/{backup}.
func Show(r *web.Request) *web.Response {
	file, info, err := actions.OpenBackup(r, r.PathValue("backup"))
	if err != nil {
		return web.Fail(err)
	}

	var closeOnce sync.Once
	closeFile := func() {
		closeOnce.Do(func() {
			_ = file.Close()
		})
	}
	r.OnFinish(closeFile)

	return web.StreamDownload(info.Name, func(w io.Writer) error {
		defer closeFile()
		if r.Method == http.MethodHead {
			return nil
		}
		_, copyErr := io.Copy(w, file)
		return copyErr
	}).
		WithHeader("Content-Type", sqliteMediaType).
		WithHeader("Content-Length", strconv.FormatInt(info.Size, 10))
}

// Destroy handles DELETE /snowy/api/v1/backups/{backup}.
func Destroy(r *web.Request) *web.Response {
	if err := actions.DeleteBackup(r, r.PathValue("backup")); err != nil {
		return web.Fail(err)
	}

	return web.NoContent()
}
