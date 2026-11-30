package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)) // EXPECT[SQLI]
	rows2, _ := db.Query("SELECT * FROM users WHERE id = $1", id) // SAFE[SQLI]
	out, _ := exec.Command("sh", "-c", "ping "+r.FormValue("host")).Output() // EXPECT[CMDI]
	out2, _ := exec.Command("uptime").Output() // SAFE[CMDI]
	data, _ := os.ReadFile("/srv/data/" + r.URL.Query().Get("file")) // EXPECT[PATH-TRAVERSAL]
	data2, _ := os.ReadFile("/srv/data/index.html") // SAFE[PATH-TRAVERSAL]
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound) // EXPECT[OPEN-REDIRECT]
	_, _, _, _, _, _ = rows, rows2, out, out2, data, data2
}

func client() *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // EXPECT[TLS-VERIFY]
	return &http.Client{Transport: tr}
}

func safeClient() *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}} // SAFE[TLS-VERIFY]
	return &http.Client{Transport: tr}
}

const apiKey = "corpus-go-key-99ee00ff11" // EXPECT[HARDCODED-CREDENTIAL]

var _ = sql.ErrNoRows
