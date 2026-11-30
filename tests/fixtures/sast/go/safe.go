package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/gob"
	"fmt"
	"html"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

// db.Query("SELECT * FROM users WHERE id = " + id); exec.Command("sh", "-c", cmd)
/* http.Redirect(w, r, r.URL.Query().Get("next"), 302); InsecureSkipVerify: true */
const help = `Never run db.Query("SELECT " + id) or exec.Command("sh", "-c", x) "quoted"`
const note = "InsecureSkipVerify: true and md5.Sum(data) are mentioned \"here\" only"

var apiKey = os.Getenv("API_KEY")

func handler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, err := db.Query("SELECT * FROM users WHERE id = $1", id)
	db.Exec("UPDATE users SET name = ? WHERE id = ?", r.FormValue("name"), id)
	n, _ := strconv.Atoi(r.FormValue("limit"))

	exec.Command("ping", "-c", "1", r.FormValue("host"))
	exec.Command("sh", "-c", "uptime")

	name := filepath.Base(r.URL.Query().Get("file"))
	data, _ := os.ReadFile(filepath.Join("/srv/data", name))
	http.ServeFile(w, r, "/srv/static/index.html")

	sum := sha256.Sum256(data)

	buf := make([]byte, 32)
	rand.Read(buf)
	token := fmt.Sprintf("%x", buf)

	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}

	http.Redirect(w, r, "/dashboard", http.StatusFound)

	http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, HttpOnly: true, Secure: true})

	w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
	w.Header().Set("Access-Control-Allow-Credentials", "true")

	if err != nil {
		log.Printf("query failed: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}

	var payload Order
	gob.NewDecoder(r.Body).Decode(&payload)

	f, _ := os.CreateTemp("", "export-*.csv")

	resp, _ := http.Get("https://api.example.com/status")

	fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.FormValue("q")))
}

func main() {
	http.HandleFunc("/", handler)
	http.ListenAndServe(":8080", nil)
}
