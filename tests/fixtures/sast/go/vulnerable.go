package main

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
	"database/sql"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
)

const apiKey = "AKIAIOSFODNN7ABCDEFG"

func handler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, err := db.Query("SELECT * FROM users WHERE id = " + id)
	q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)
	db.Exec(q)

	exec.Command("sh", "-c", "ping -c 1 "+r.FormValue("host"))
	exec.Command(tool, "--version")

	data, _ := os.ReadFile("/srv/data/" + r.URL.Query().Get("file"))
	http.ServeFile(w, r, r.FormValue("path"))

	sum := md5.Sum(data)
	h := sha1.New()
	block, _ := des.NewCipher(key)

	token := fmt.Sprintf("%d", rand.Int63())
	sessionKey := rand.Intn(1000000)

	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}

	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)

	http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, HttpOnly: false})

	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	w.Header().Set("Access-Control-Allow-Credentials", "true")

	if err != nil {
		fmt.Fprintf(w, "failed: %v", err)
	}

	if password == "letmein" {
		grant()
	}

	os.WriteFile("/tmp/export.csv", data, 0644)

	resp, _ := http.Get(r.FormValue("url"))

	fmt.Fprintf(w, "<p>%s</p>", r.FormValue("q"))

	claims, _, _ := parser.ParseUnverified(raw, &jwt.MapClaims{})
}
