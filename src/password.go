package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// パスワード形式 v3
//
//	マジック / 版=3 / 暗号文長 / salt(16) / wrapNonce(12) / 包んだマスター鍵(48) / dataNonce(12) / 暗号文
//
// パスワード自体は保存しない。PBKDF2(60万回)で鍵を作り、マスター鍵を包む。
// パスワードが無ければマスター鍵は取り出せず、データは読めない。
const headerSizeV3 = 8 + 4 + 8 + 16 + 12 + 48 + 12

var errLocked = errors.New("locked")

type passwordState struct {
	mu         sync.Mutex
	locked     bool
	set        bool
	masterKey  []byte
	salt       []byte
	wrapNonce  []byte
	wrappedKey []byte
	attempts   int
	lockUntil  time.Time
}

var pw passwordState

func derivePasswordKey(password string, salt []byte) ([]byte, error) {
	// アプリ固有の値を混ぜる (難読化層)。本命はPBKDF2の計算量。
	material := password + "\x00" + string(embeddedSecret)
	return pbkdf2.Key(sha256.New, material, salt, 600000, 32)
}

func gcmFor(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encodeV3(payload []byte) ([]byte, error) {
	pw.mu.Lock()
	master, salt, wrapNonce, wrapped := pw.masterKey, pw.salt, pw.wrapNonce, pw.wrappedKey
	pw.mu.Unlock()
	if master == nil {
		return nil, errLocked
	}
	compressed, err := gzipBytes(payload)
	if err != nil {
		return nil, err
	}
	gcm, err := gcmFor(master)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, compressed, magic)
	out := make([]byte, 0, headerSizeV3+len(ciphertext))
	out = append(out, magic...)
	out = binary.LittleEndian.AppendUint32(out, 3)
	out = binary.LittleEndian.AppendUint64(out, uint64(len(ciphertext)))
	out = append(out, salt...)
	out = append(out, wrapNonce...)
	out = append(out, wrapped...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// v3ファイルからマスター鍵を取り出す。passwordが空なら解錠済み鍵を使う。
func unwrapMaster(raw []byte, password string) ([]byte, error) {
	if len(raw) < headerSizeV3 {
		return nil, errors.New("too short")
	}
	salt := raw[20:36]
	wrapNonce := raw[36:48]
	wrapped := raw[48:96]
	if password == "" {
		pw.mu.Lock()
		defer pw.mu.Unlock()
		if pw.masterKey == nil {
			return nil, errLocked
		}
		return pw.masterKey, nil
	}
	kek, err := derivePasswordKey(password, salt)
	if err != nil {
		return nil, err
	}
	gcm, err := gcmFor(kek)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, wrapNonce, wrapped, magic)
}

func decodeV3(raw []byte, password string) ([]byte, error) {
	if len(raw) < headerSizeV3 {
		return nil, errors.New("too short")
	}
	length := binary.LittleEndian.Uint64(raw[12:20])
	if length != uint64(len(raw)-headerSizeV3) {
		return nil, errors.New("length mismatch")
	}
	master, err := unwrapMaster(raw, password)
	if err != nil {
		return nil, err
	}
	gcm, err := gcmFor(master)
	if err != nil {
		return nil, err
	}
	compressed, err := gcm.Open(nil, raw[96:headerSizeV3], raw[headerSizeV3:], magic)
	if err != nil {
		return nil, err
	}
	return gunzip(compressed)
}

func fileVersion(dir, name string) uint32 {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || len(raw) < 12 || !bytes.Equal(raw[:8], magic) {
		return 0
	}
	return binary.LittleEndian.Uint32(raw[8:12])
}

func initPasswordState(dir string) {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	if fileVersion(dir, "shift-data.shift") == 3 || fileVersion(dir, "shift-data.shift.bak") == 3 {
		pw.set = true
		pw.locked = true
	}
}

func isLocked() bool {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	return pw.locked
}

func passwordIsSet() bool {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	return pw.set
}

// パスワードで解錠する。成功したらマスター鍵をメモリに保持する。
func unlock(dir, password string) error {
	pw.mu.Lock()
	if time.Now().Before(pw.lockUntil) {
		pw.mu.Unlock()
		return errors.New("too many attempts")
	}
	pw.mu.Unlock()

	var candidates [][]byte
	for _, name := range []string{"shift-data.shift", "shift-data.shift.bak"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil && len(data) >= headerSizeV3 &&
			binary.LittleEndian.Uint32(data[8:12]) == 3 {
			candidates = append(candidates, data)
		}
	}
	if len(candidates) == 0 {
		return errors.New("no locked data")
	}
	// 本体が壊れていてもバックアップ側の包んだ鍵で開けるように、両方試す
	var raw []byte
	var master []byte
	var err error
	for _, cand := range candidates {
		master, err = unwrapMaster(cand, password)
		if err == nil {
			raw = cand
			break
		}
	}
	if err != nil {
		pw.mu.Lock()
		pw.attempts++
		if pw.attempts >= 5 {
			pw.lockUntil = time.Now().Add(30 * time.Second)
			pw.attempts = 0
		}
		pw.mu.Unlock()
		time.Sleep(time.Second)
		return errors.New("wrong password")
	}
	// 本体も復号できるか確認してから解錠扱いにする
	if _, err := decodeV3WithMaster(raw, master); err != nil {
		// 本体が壊れている場合はバックアップで試す
		bak, readErr := os.ReadFile(filepath.Join(dir, "shift-data.shift.bak"))
		if readErr != nil {
			return err
		}
		if _, err := decodeV3WithMaster(bak, master); err != nil {
			return err
		}
		raw = bak
	}
	pw.mu.Lock()
	pw.masterKey = master
	pw.salt = append([]byte(nil), raw[20:36]...)
	pw.wrapNonce = append([]byte(nil), raw[36:48]...)
	pw.wrappedKey = append([]byte(nil), raw[48:96]...)
	pw.locked = false
	pw.attempts = 0
	pw.mu.Unlock()
	return nil
}

func decodeV3WithMaster(raw, master []byte) ([]byte, error) {
	if len(raw) < headerSizeV3 {
		return nil, errors.New("too short")
	}
	gcm, err := gcmFor(master)
	if err != nil {
		return nil, err
	}
	compressed, err := gcm.Open(nil, raw[96:headerSizeV3], raw[headerSizeV3:], magic)
	if err != nil {
		return nil, err
	}
	return gunzip(compressed)
}

func lockNow() {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	if pw.set {
		pw.locked = true
		pw.masterKey = nil
	}
}

// パスワードを設定・変更する。既存データは呼び出し側で保存し直す。
func setPassword(password string) error {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	if pw.masterKey == nil {
		master := make([]byte, 32)
		if _, err := rand.Read(master); err != nil {
			return err
		}
		pw.masterKey = master
	}
	salt := make([]byte, 16)
	wrapNonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	if _, err := rand.Read(wrapNonce); err != nil {
		return err
	}
	kek, err := derivePasswordKey(password, salt)
	if err != nil {
		return err
	}
	gcm, err := gcmFor(kek)
	if err != nil {
		return err
	}
	pw.salt = salt
	pw.wrapNonce = wrapNonce
	pw.wrappedKey = gcm.Seal(nil, wrapNonce, pw.masterKey, magic)
	pw.set = true
	pw.locked = false
	return nil
}

func removePassword() {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	pw.set = false
	pw.locked = false
	pw.masterKey = nil
	pw.salt = nil
	pw.wrapNonce = nil
	pw.wrappedKey = nil
}
