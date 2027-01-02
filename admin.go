package main

import (
	"net/http"
	"sort"
)

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (string, bool) {
	_, user, logged, failed := s.auth(r)
	if failed || !logged || user == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return "", false
	}
	for _, name := range s.liveCfg().admins {
		if user == name {
			return user, true
		}
	}
	http.Error(w, "forbidden", http.StatusForbidden)
	return "", false
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	live := s.liveCfg()
	users := make([]map[string]any, 0, len(live.users))
	for _, u := range live.users {
		users = append(users, map[string]any{"name": u.Name, "perms": u.Perms.String(), "groups": u.Groups})
	}
	groups := make([]string, 0, len(live.groups))
	for name := range live.groups {
		groups = append(groups, name)
	}
	shares := make([]map[string]string, 0, len(live.shares))
	for id, share := range live.shares {
		shares = append(shares, map[string]string{"id": id, "name": share.Name, "root": share.Root})
	}
	sort.Strings(groups)
	writeJSON(w, http.StatusOK, map[string]any{
		"users": users, "groups": groups, "shares": shares,
		"admins": append([]string(nil), live.admins...), "webdav": s.cfg.WebDAV,
		"webdav_listen": append([]string(nil), s.cfg.WebDAVListen...),
	})
}

func (s *Server) handleAdminReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	report, err := s.ReloadConfig()
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}
