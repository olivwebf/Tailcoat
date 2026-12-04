// Package push sends notifications to the browsers that asked for them,
// through each browser's own push service, as the Web Push standards
// describe (RFC 8030, RFC 8291, RFC 8292).
//
// A browser that subscribes hands the page an address at its vendor's push
// service and a public key. To notify it, the agent encrypts a short
// message to that key and posts it to that address. The push service sees
// that a message was sent and how long it is, and cannot read it.
//
// This is the one place the agent connects to the internet for something
// the owner did not name in the config, so it is narrow: only when
// [notifications] is on, only to the push services listed in endpoint.go,
// and only to addresses on the public internet.
package push

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	// recordSize is the size of the one record a message is sent in.
	recordSize = 4096
	// MaxPayload is the longest message that fits in it: the record less
	// the header, the padding delimiter and the authentication tag.
	MaxPayload = recordSize - 86 - 1 - 16

	keyLen  = 65 // an uncompressed P-256 point
	authLen = 16
	saltLen = 16
)

var b64 = base64.RawURLEncoding

// Encrypt returns payload encrypted for the browser whose public key is
// uaPublic and whose authentication secret is auth, as the body of a
// request with Content-Encoding: aes128gcm.
func Encrypt(payload, uaPublic, auth []byte) ([]byte, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	return encrypt(payload, uaPublic, auth, priv, salt)
}

// encrypt is Encrypt with the sender's key and the salt given, so that it
// can be checked against the standard's worked example.
func encrypt(payload, uaPublic, auth []byte, priv *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, errors.New("the message is too long")
	}
	if len(auth) != authLen || len(salt) != saltLen {
		return nil, errors.New("the subscription's keys are not the right length")
	}
	ua, err := ecdh.P256().NewPublicKey(uaPublic)
	if err != nil {
		return nil, errors.New("the subscription's public key is not valid")
	}
	shared, err := priv.ECDH(ua)
	if err != nil {
		return nil, errors.New("the subscription's public key is not valid")
	}
	asPublic := priv.PublicKey().Bytes()

	// RFC 8291, section 3.4: the shared secret is mixed with the
	// authentication secret and both public keys.
	info := append([]byte("WebPush: info\x00"), uaPublic...)
	info = append(info, asPublic...)
	ikm := expand(hkdf.Extract(sha256.New, shared, auth), info, 32)
	// RFC 8188, section 2.2: the key and nonce for the one record.
	prk := hkdf.Extract(sha256.New, ikm, salt)
	key := expand(prk, []byte("Content-Encoding: aes128gcm\x00"), 16)
	nonce := expand(prk, []byte("Content-Encoding: nonce\x00"), 12)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 86+len(payload)+1+gcm.Overhead())
	out = append(out, salt...)
	out = binary.BigEndian.AppendUint32(out, recordSize)
	out = append(out, byte(len(asPublic)))
	out = append(out, asPublic...)
	// 0x02 ends the last record; no padding follows it.
	plain := append(append(make([]byte, 0, len(payload)+1), payload...), 0x02)
	return gcm.Seal(out, nonce, plain, nil), nil
}

func expand(prk, info []byte, n int) []byte {
	out := make([]byte, n)
	// Reading n <= 32 bytes from HKDF-SHA256 cannot fail.
	_, _ = io.ReadFull(hkdf.Expand(sha256.New, prk, info), out)
	return out
}

// vapidLifetime is how long a signed statement of who is sending is good
// for. The standard allows a day; some services refuse one that long.
const vapidLifetime = 12 * time.Hour

// authorization returns the Authorization header that tells a push service
// which server is sending (RFC 8292). audience is the push service's
// origin, and subject says how to reach whoever runs the sender.
func authorization(key *ecdsa.PrivateKey, audience, subject string, now time.Time) (string, error) {
	header := b64.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`))
	claims, err := json.Marshal(struct {
		Aud string `json:"aud"`
		Exp int64  `json:"exp"`
		Sub string `json:"sub"`
	}{audience, now.Add(vapidLifetime).Unix(), subject})
	if err != nil {
		return "", err
	}
	signed := header + "." + b64.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", err
	}
	// The signature is the two numbers, each as 32 bytes.
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	pub, err := publicKey(key)
	if err != nil {
		return "", err
	}
	return "vapid t=" + signed + "." + b64.EncodeToString(sig) + ", k=" + pub, nil
}

// publicKey is the server's public key as browsers and push services take
// it: the uncompressed point, in URL-safe base64.
func publicKey(key *ecdsa.PrivateKey) (string, error) {
	pub, err := key.PublicKey.ECDH()
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(pub.Bytes()), nil
}
