package main

import (
	"database/sql"
	"fmt"
	"html"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

var db *sql.DB

func user(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT * FROM users WHERE id = $1", r.URL.Query().Get("id"))
}

func page(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil {
		return
	}
	db.Query(fmt.Sprintf("SELECT * FROM users LIMIT 10 OFFSET %d", n*10))
}

func ping(w http.ResponseWriter, r *http.Request) {
	exec.Command("ping", "-c", "1", "127.0.0.1").Run()
}

func file(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	data, _ := os.ReadFile("/srv/files/" + name)
	w.Write(data)
}

func hello(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(r.URL.Query().Get("name")))
}
