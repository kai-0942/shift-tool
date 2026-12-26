package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// 同じWi-Fi内の端末とファイルを受け渡すための共有サーバー。
// 開始したときだけ待ち受け、URL内のランダムなコードを知る相手だけが使える。
type shareState struct {
	mu         sync.Mutex
	ln         net.Listener
	token      string
	dir        string
	sharedName string
	sharedPath string
}

var share shareState

const sharePort = 17322

func lanIPs() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, ip.String())
		}
	}
	sort.Strings(ips)
	return ips
}

func (s *shareState) start(dir string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.urlsLocked(), nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", sharePort))
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		ln.Close()
		return nil, err
	}
	s.ln = ln
	s.token = hex.EncodeToString(buf)
	s.dir = dir
	go func() { _ = http.Serve(ln, http.HandlerFunc(s.handle)) }()
	return s.urlsLocked(), nil
}

func (s *shareState) urlsLocked() []string {
	var urls []string
	for _, ip := range lanIPs() {
		urls = append(urls, fmt.Sprintf("http://%s:%d/s/%s/", ip, sharePort, s.token))
	}
	if len(urls) == 0 {
		urls = append(urls, fmt.Sprintf("http://127.0.0.1:%d/s/%s/", sharePort, s.token))
	}
	return urls
}

func (s *shareState) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		s.ln.Close()
		s.ln = nil
		s.token = ""
	}
}

func (s *shareState) status() (bool, []string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return false, nil, s.sharedName
	}
	return true, s.urlsLocked(), s.sharedName
}

func (s *shareState) setSharedFile(name, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sharedName = name
	s.sharedPath = path
}

func (s *shareState) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	token, dir, sharedName, sharedPath := s.token, s.dir, s.sharedName, s.sharedPath
	s.mu.Unlock()
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "s" ||
		subtle.ConstantTimeCompare([]byte(parts[1]), []byte(token)) != 1 {
		http.NotFound(w, r)
		return
	}
	action := ""
	if len(parts) >= 3 {
		action = parts[2]
	}
	switch action {
	case "":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		sharedLink := ""
		if sharedName != "" {
			sharedLink = fmt.Sprintf(`<p><a href="file">共有ファイル「%s」をダウンロード</a></p>`, htmlEscape(sharedName))
		}
		fmt.Fprintf(w, `<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>シフト表 共有</title>
<style>body{font-family:"Yu Gothic UI",sans-serif;margin:24px;color:#222}a{color:#2f5597}</style></head><body>
<h2>シフト表 共有</h2>
<p><a href="data">シフト表データ (.shift) をダウンロード</a></p>
%s
<form method="post" action="upload" enctype="multipart/form-data">
<p>ファイルを送る: <input type="file" name="file" required> <button type="submit">送信</button></p>
</form>
</body></html>`, sharedLink)
	case "data":
		data, err := os.ReadFile(filepath.Join(dir, "shift-data.shift"))
		if err != nil {
			http.Error(w, "データがありません", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename=\"shift-data.shift\"")
		_, _ = w.Write(data)
	case "file":
		if sharedPath == "" {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile(sharedPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition",
			"attachment; filename*=UTF-8''"+url.PathEscape(sharedName))
		_, _ = w.Write(data)
	case "upload":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 50<<20)
		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "ファイルを受け取れませんでした", http.StatusBadRequest)
			return
		}
		defer file.Close()
		inbox := filepath.Join(dir, "受信ファイル")
		if err := os.MkdirAll(inbox, 0o755); err != nil {
			http.Error(w, "保存できませんでした", http.StatusInternalServerError)
			return
		}
		name := time.Now().Format("20060102-150405") + "-" + filepath.Base(header.Filename)
		out, err := os.Create(filepath.Join(inbox, name))
		if err != nil {
			http.Error(w, "保存できませんでした", http.StatusInternalServerError)
			return
		}
		_, err = io.Copy(out, file)
		out.Close()
		if err != nil {
			http.Error(w, "保存できませんでした", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!DOCTYPE html><html lang="ja"><head><meta charset="utf-8"><title>送信完了</title></head><body><p>送信しました。</p><p><a href="./">戻る</a></p></body></html>`)
	default:
		http.NotFound(w, r)
	}
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

type inboxEntry struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Time string `json:"time"`
}

func listInbox(dir string) []inboxEntry {
	entries, err := os.ReadDir(filepath.Join(dir, "受信ファイル"))
	if err != nil {
		return []inboxEntry{}
	}
	var list []inboxEntry
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		list = append(list, inboxEntry{
			Name: e.Name(), Size: info.Size(),
			Time: info.ModTime().Format("2006-01-02 15:04"),
		})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name > list[j].Name })
	if list == nil {
		list = []inboxEntry{}
	}
	return list
}

// 受信ファイルや書き出しファイルからデータ本体を取り出す (.shift / JSON)
func payloadFromFile(raw []byte) ([]byte, error) {
	if payload, err := decodeData(raw); err == nil {
		return payload, nil
	}
	if json.Valid(raw) {
		return raw, nil
	}
	return nil, fmt.Errorf("unsupported file")
}
