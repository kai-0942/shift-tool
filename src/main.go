package main

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

//go:embed index.html
var indexHTML []byte

const appVersion = "0.9.4"
const addr = "127.0.0.1:17321"
const appURL = "http://" + addr + "/"

// データファイル形式 (.shift) v2
//
//	8バイト  マジック "SHFTDAT1"
//	4バイト  形式バージョン (uint32) = 2
//	8バイト  暗号文長 (uint64)
//	16バイト salt / 12バイト nonce
//	以降     AES-256-GCMで暗号化したgzip圧縮データ
//
// 鍵はexe内の秘密値からファイルごとのsaltで導出する。中身を直接読んだり
// 書き換えたりはできないが、exeを解析すれば鍵は取り出せるため、
// 本物の秘匿ではなく改ざん・のぞき見防止の位置づけ。
// v1 (圧縮のみ) も読み込める。壊れていれば .bak に切り替える。
var magic = []byte("SHFTDAT1")

const formatVersion = 2
const headerSizeV1 = 8 + 4 + 8 + 32
const headerSizeV2 = 8 + 4 + 8 + 16 + 12

var embeddedSecret = []byte("shift-tool-data-key-7f3a9c51e8b24d06a1f5c893")

func deriveKey(salt []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, embeddedSecret, salt, "shift-data-v2", 32)
}

func gzipBytes(payload []byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(payload); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeData(payload []byte) ([]byte, error) {
	if passwordIsSet() {
		return encodeV3(payload)
	}
	compressed, err := gzipBytes(payload)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key, err := deriveKey(salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, compressed, magic)
	out := make([]byte, 0, headerSizeV2+len(ciphertext))
	out = append(out, magic...)
	out = binary.LittleEndian.AppendUint32(out, formatVersion)
	out = binary.LittleEndian.AppendUint64(out, uint64(len(ciphertext)))
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

func decodeData(raw []byte) ([]byte, error) {
	if len(raw) < 20 || !bytes.Equal(raw[:8], magic) {
		return nil, errors.New("bad magic")
	}
	version := binary.LittleEndian.Uint32(raw[8:12])
	length := binary.LittleEndian.Uint64(raw[12:20])
	var compressed []byte
	switch version {
	case 1:
		if len(raw) < headerSizeV1 || length != uint64(len(raw)-headerSizeV1) {
			return nil, errors.New("length mismatch")
		}
		compressed = raw[headerSizeV1:]
		payload, err := gunzip(compressed)
		if err != nil {
			return nil, err
		}
		if sum := sha256.Sum256(payload); !bytes.Equal(sum[:], raw[20:headerSizeV1]) {
			return nil, errors.New("checksum mismatch")
		}
		if !json.Valid(payload) {
			return nil, errors.New("invalid payload")
		}
		return payload, nil
	case 2:
		if len(raw) < headerSizeV2 || length != uint64(len(raw)-headerSizeV2) {
			return nil, errors.New("length mismatch")
		}
		salt := raw[20:36]
		nonce := raw[36:headerSizeV2]
		key, err := deriveKey(salt)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		compressed, err = gcm.Open(nil, nonce, raw[headerSizeV2:], magic)
		if err != nil {
			return nil, err
		}
	case 3:
		payload, err := decodeV3(raw, "")
		if err != nil {
			return nil, err
		}
		if !json.Valid(payload) {
			return nil, errors.New("invalid payload")
		}
		return payload, nil
	default:
		return nil, errors.New("unsupported version")
	}
	payload, err := gunzip(compressed)
	if err != nil {
		return nil, err
	}
	if !json.Valid(payload) {
		return nil, errors.New("invalid payload")
	}
	return payload, nil
}

func gunzip(compressed []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(gz, 64<<20))
}

func dataDir() string {
	if dir := os.Getenv("SHIFT_DATA_DIR"); dir != "" {
		return dir
	}
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func loadNamed(dir, name string) []byte {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil
	}
	payload, err := decodeData(raw)
	if err != nil {
		return nil
	}
	return payload
}

func loadData(dir string) []byte {
	// 本体 -> バックアップ -> 旧形式JSON の順に試す
	for _, name := range []string{"shift-data.shift", "shift-data.shift.bak"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if payload, err := decodeData(raw); err == nil {
			return payload
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "shift-data.json")); err == nil && json.Valid(raw) {
		return raw
	}
	return nil
}

func saveData(dir string, payload []byte) error {
	if err := saveNamed(dir, "shift-data.shift", payload, true); err != nil {
		return err
	}
	// 旧形式の平文が残ると暗号化・パスワードの意味がなくなるため消す
	_ = os.Remove(filepath.Join(dir, "shift-data.json"))
	return nil
}

func saveNamed(dir, name string, payload []byte, keepBackup bool) error {
	encoded, err := encodeData(payload)
	if err != nil {
		return err
	}
	file := filepath.Join(dir, name)
	// 直前の正常な状態をバックアップに残す
	if keepBackup {
		if prev, err := os.ReadFile(file); err == nil {
			if _, err := decodeData(prev); err == nil {
				_ = os.WriteFile(file+".bak", prev, 0o644)
			}
		}
	}
	// 一時ファイルに書いてから置き換える（途中で電源が切れても本体は壊れない）
	tmp := file + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(encoded); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

func openBrowser() {
	if os.Getenv("NO_OPEN") != "" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", appURL)
	case "darwin":
		cmd = exec.Command("open", appURL)
	default:
		cmd = exec.Command("xdg-open", appURL)
	}
	_ = cmd.Start()
}

func main() {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		// すでに起動している場合はその画面を開くだけ
		openBrowser()
		return
	}

	dir := dataDir()
	initPasswordState(dir)
	requireUnlocked := func(w http.ResponseWriter) bool {
		if isLocked() {
			http.Error(w, "locked", http.StatusLocked)
			return false
		}
		return true
	}
	// 前回が正常終了でなければマーカーが残っている
	marker := filepath.Join(dir, ".shift-session")
	_, markerErr := os.Stat(marker)
	abnormalExit := markerErr == nil
	_ = os.WriteFile(marker, []byte("running"), 0o644)
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		if !requireUnlocked(w) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			data := loadData(dir)
			if data == nil {
				_, _ = w.Write([]byte("null"))
				return
			}
			_, _ = w.Write(data)
		case http.MethodPost:
			body, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
			if err != nil || !json.Valid(body) {
				http.Error(w, "bad data", http.StatusBadRequest)
				return
			}
			if err := saveData(dir, body); err != nil {
				http.Error(w, "save failed", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte("ok"))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		var draft []byte
		if !isLocked() {
			draft = loadNamed(dir, "shift-data.draft.shift")
		}
		resp := map[string]any{
			"abnormal": abnormalExit, "draft": nil,
			"locked": isLocked(), "passwordSet": passwordIsSet(),
		}
		if draft != nil {
			resp["draft"] = json.RawMessage(draft)
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/api/draft", func(w http.ResponseWriter, r *http.Request) {
		if !requireUnlocked(w) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPost:
			body, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
			if err != nil || !json.Valid(body) {
				http.Error(w, "bad data", http.StatusBadRequest)
				return
			}
			if err := saveNamed(dir, "shift-data.draft.shift", body, false); err != nil {
				http.Error(w, "save failed", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte("ok"))
		case http.MethodDelete:
			_ = os.Remove(filepath.Join(dir, "shift-data.draft.shift"))
			_, _ = w.Write([]byte("ok"))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/api/lan/start", func(w http.ResponseWriter, r *http.Request) {
		if !requireUnlocked(w) {
			return
		}
		urls, err := share.start(dir)
		if err != nil {
			http.Error(w, "共有を開始できませんでした", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"urls": urls})
	})
	mux.HandleFunc("/api/lan/stop", func(w http.ResponseWriter, r *http.Request) {
		share.stop()
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/lan/status", func(w http.ResponseWriter, r *http.Request) {
		running, urls, sharedName := share.status()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"running": running, "urls": urls, "sharedName": sharedName,
			"inbox": listInbox(dir),
		})
	})
	mux.HandleFunc("/api/share/file", func(w http.ResponseWriter, r *http.Request) {
		if !requireUnlocked(w) {
			return
		}
		name, _ := url.PathUnescape(r.Header.Get("X-Filename"))
		name = filepath.Base(name)
		if name == "" || name == "." {
			http.Error(w, "ファイル名がありません", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 50<<20))
		if err != nil {
			http.Error(w, "受け取れませんでした", http.StatusBadRequest)
			return
		}
		shareDir := filepath.Join(dir, ".share")
		if err := os.MkdirAll(shareDir, 0o755); err != nil {
			http.Error(w, "保存できませんでした", http.StatusInternalServerError)
			return
		}
		path := filepath.Join(shareDir, name)
		if err := os.WriteFile(path, body, 0o644); err != nil {
			http.Error(w, "保存できませんでした", http.StatusInternalServerError)
			return
		}
		share.setSharedFile(name, path)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/export", func(w http.ResponseWriter, r *http.Request) {
		if !requireUnlocked(w) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		payload := loadData(dir)
		if payload == nil {
			http.Error(w, "データがありません", http.StatusNotFound)
			return
		}
		encoded, err := encodeData(payload)
		if err != nil {
			http.Error(w, "書き出せませんでした", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", "attachment; filename=\"shift-data.shift\"")
		_, _ = w.Write(encoded)
	})
	mux.HandleFunc("/api/import", func(w http.ResponseWriter, r *http.Request) {
		if !requireUnlocked(w) {
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 50<<20))
		if err != nil {
			http.Error(w, "受け取れませんでした", http.StatusBadRequest)
			return
		}
		payload, err := payloadFromFile(body)
		if err != nil {
			// パスワード付きファイルはヘッダーのパスワードで開く
			if pwHeader := r.Header.Get("X-Password"); pwHeader != "" {
				if decoded, derr := url.PathUnescape(pwHeader); derr == nil {
					pwHeader = decoded
				}
				payload, err = decodeV3(body, pwHeader)
			}
		}
		if err != nil {
			http.Error(w, "password required", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(payload)
	})
	mux.HandleFunc("/api/inbox/apply", func(w http.ResponseWriter, r *http.Request) {
		if !requireUnlocked(w) {
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		raw, err := os.ReadFile(filepath.Join(dir, "受信ファイル", filepath.Base(req.Name)))
		if err != nil {
			http.Error(w, "ファイルがありません", http.StatusNotFound)
			return
		}
		payload, err := payloadFromFile(raw)
		if err != nil {
			http.Error(w, "読み込める形式ではありません", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(payload)
	})
	rewriteAll := func(payloads map[string][]byte) {
		for name, payload := range payloads {
			if payload != nil {
				_ = saveNamed(dir, name, payload, false)
			}
		}
	}
	collectPayloads := func() map[string][]byte {
		payloads := map[string][]byte{}
		for _, name := range []string{"shift-data.shift", "shift-data.shift.bak", "shift-data.draft.shift"} {
			if payload := loadNamed(dir, name); payload != nil {
				payloads[name] = payload
			}
		}
		return payloads
	}
	mux.HandleFunc("/api/unlock", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := unlock(dir, req.Password); err != nil {
			http.Error(w, "wrong password", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/password", func(w http.ResponseWriter, r *http.Request) {
		if !requireUnlocked(w) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		var req struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Password) < 4 {
			http.Error(w, "パスワードは4文字以上にしてください", http.StatusBadRequest)
			return
		}
		payloads := collectPayloads()
		if err := setPassword(req.Password); err != nil {
			http.Error(w, "設定できませんでした", http.StatusInternalServerError)
			return
		}
		rewriteAll(payloads)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/password/remove", func(w http.ResponseWriter, r *http.Request) {
		if !requireUnlocked(w) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		payloads := collectPayloads()
		removePassword()
		rewriteAll(payloads)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/lock", func(w http.ResponseWriter, r *http.Request) {
		share.stop()
		lockNow()
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/about", func(w http.ResponseWriter, r *http.Request) {
		hash := ""
		if exe, err := os.Executable(); err == nil {
			if data, err := os.ReadFile(exe); err == nil {
				sum := sha256.Sum256(data)
				hash = fmt.Sprintf("%x", sum)
			}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": appVersion, "sha256": hash,
		})
	})
	mux.HandleFunc("/api/quit", func(w http.ResponseWriter, r *http.Request) {
		share.stop()
		_ = os.Remove(marker)
		_ = os.Remove(filepath.Join(dir, "shift-data.draft.shift"))
		_, _ = w.Write([]byte("ok"))
		go func() {
			time.Sleep(100 * time.Millisecond)
			os.Exit(0)
		}()
	})

	// 他サイトからの操作（CSRF / DNS rebinding）を防ぐ。
	// 自分の画面（127.0.0.1 / localhost）以外からの要求は受け付けない。
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != addr && r.Host != "localhost:17321" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" &&
			origin != "http://"+addr && origin != "http://localhost:17321" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
	go openBrowser()
	_ = http.Serve(ln, handler)
}
