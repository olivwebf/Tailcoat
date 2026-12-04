package push

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/statefile"
)

const (
	// FileName is the file inside the state directory that holds the
	// server's key and the subscriptions.
	FileName = "push.json"

	fileVersion = 1
	maxFileSize = 1 << 20

	// MaxSubscriptions is how many browsers can be subscribed at once.
	MaxSubscriptions = 64
	// maxPerDevice is how many of them one device can hold: a browser or
	// two, and the page installed as an app.
	maxPerDevice = 4
)

// ErrFull means MaxSubscriptions browsers are subscribed already.
var ErrFull = errors.New("too many devices receive notifications already; remove one first")

// ErrNotSaved means a subscription was acceptable and could not be written
// to the store's file.
var ErrNotSaved = errors.New("the subscription could not be saved")

// Subscription is one browser that asked for notifications.
type Subscription struct {
	// Endpoint is the browser's address at its push service. Whoever has
	// it and the two keys could do nothing but send that browser
	// messages; even so, none of the three is ever served to the page.
	Endpoint string `json:"endpoint"`
	// P256DH and Auth are the browser's public key and authentication
	// secret, in URL-safe base64 as the browser gives them.
	P256DH string `json:"p256dh"`
	Auth   string `json:"auth"`
	// Login and Node say which Tailscale account and device subscribed,
	// and Device is tailscaled's own name for the device.
	Login  string    `json:"login,omitempty"`
	Node   string    `json:"node,omitempty"`
	Device string    `json:"device,omitempty"`
	Added  time.Time `json:"added"`
}

// ID names a subscription without giving away its address: the start of
// the address's SHA-256. The page works out the same for its own.
func (s Subscription) ID() string { return EndpointID(s.Endpoint) }

// EndpointID is the ID of the subscription with this address.
func EndpointID(endpoint string) string {
	sum := sha256.Sum256([]byte(endpoint))
	return hex.EncodeToString(sum[:8])
}

// keys decodes and checks the browser's keys.
func (s Subscription) keys() (public, auth []byte, err error) {
	bad := errors.New("the subscription's keys are not valid")
	if len(s.P256DH) > 128 || len(s.Auth) > 64 {
		return nil, nil, bad
	}
	public, err = b64.DecodeString(s.P256DH)
	if err != nil || len(public) != keyLen {
		return nil, nil, bad
	}
	if _, err := ecdh.P256().NewPublicKey(public); err != nil {
		return nil, nil, bad
	}
	auth, err = b64.DecodeString(s.Auth)
	if err != nil || len(auth) != authLen {
		return nil, nil, bad
	}
	return public, auth, nil
}

// Store holds the server's key and the subscriptions, and keeps them in a
// file in the agent's state directory.
type Store struct {
	path string
	log  *slog.Logger
	// known says which hosts are push services. Tests replace it.
	known func(host string) bool

	mu   sync.Mutex
	key  *ecdsa.PrivateKey
	pub  string
	subs []Subscription
}

// Path returns the store's place in a state directory.
func Path(stateDir string) string { return filepath.Join(stateDir, FileName) }

type fileFormat struct {
	Version int `json:"version"`
	// Key is the server's private key, PKCS #8 in base64.
	Key           string         `json:"key"`
	Subscriptions []Subscription `json:"subscriptions"`
}

// Open reads the store at path, or starts a new one with a new key. An
// empty path keeps everything in memory.
//
// A file that cannot be used is replaced: the subscriptions in it are lost,
// and each browser subscribes afresh the next time notifications are turned
// on in it.
func Open(path string, log *slog.Logger) (*Store, error) {
	s := &Store{path: path, log: log, known: knownHost}
	if err := s.load(); err != nil {
		if !errors.Is(err, statefile.ErrNotExist) {
			log.Warn("the saved notification subscriptions cannot be used; starting afresh", "err", err)
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		s.key, s.subs = key, nil
		if err := s.save(); err != nil {
			return nil, fmt.Errorf("cannot save the notification key: %w", err)
		}
	}
	pub, err := publicKey(s.key)
	if err != nil {
		return nil, err
	}
	s.pub = pub
	return s, nil
}

func (s *Store) load() error {
	if s.path == "" {
		return statefile.ErrNotExist
	}
	data, err := statefile.Read(s.path, maxFileSize)
	if err != nil {
		if errors.Is(err, statefile.ErrNotExist) {
			return err
		}
		return fmt.Errorf("the file %w", err)
	}
	var in fileFormat
	if err := json.Unmarshal(data, &in); err != nil || in.Version != fileVersion {
		return errors.New("the file is not in a form this version reads")
	}
	der, err := b64.DecodeString(in.Key)
	if err != nil {
		return errors.New("the key in the file is not valid")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return errors.New("the key in the file is not valid")
	}
	s.key = key
	// The file is the agent's own, but a subscription in it is used as
	// an address to post to: keep only what would be accepted today.
	for _, sub := range in.Subscriptions {
		if len(s.subs) >= MaxSubscriptions {
			break
		}
		if _, err := checkEndpoint(sub.Endpoint, s.known); err != nil {
			continue
		}
		if _, _, err := sub.keys(); err != nil {
			continue
		}
		s.subs = append(s.subs, sub)
	}
	return nil
}

// save writes the file. The caller holds mu, or is Open.
func (s *Store) save() error {
	if s.path == "" {
		return nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(s.key)
	if err != nil {
		return err
	}
	subs := s.subs
	if subs == nil {
		subs = []Subscription{}
	}
	data, err := json.Marshal(fileFormat{Version: fileVersion, Key: b64.EncodeToString(der), Subscriptions: subs})
	if err != nil {
		return err
	}
	return statefile.Write(s.path, data)
}

// PublicKey is the server's public key, which a browser is given when it
// subscribes.
func (s *Store) PublicKey() string { return s.pub }

// Add records a subscription, replacing one with the same address. It
// returns an error if the address is not at a known push service, if the
// keys are not valid, or if no more can be held.
func (s *Store) Add(sub Subscription) error {
	if _, err := checkEndpoint(sub.Endpoint, s.known); err != nil {
		return err
	}
	if _, _, err := sub.keys(); err != nil {
		return err
	}
	sub.Login, sub.Node, sub.Device = clip(sub.Login), clip(sub.Node), clip(sub.Device)
	sub.Added = sub.Added.UTC().Truncate(time.Second)

	s.mu.Lock()
	defer s.mu.Unlock()
	before := append([]Subscription(nil), s.subs...)
	kept := s.subs[:0:0]
	for _, old := range s.subs {
		if old.Endpoint != sub.Endpoint {
			kept = append(kept, old)
		}
	}
	// A device that keeps subscribing replaces its own oldest, and
	// cannot crowd out the others.
	if sub.Device != "" {
		var own []int
		for i, old := range kept {
			if old.Device == sub.Device {
				own = append(own, i)
			}
		}
		sort.SliceStable(own, func(a, b int) bool { return kept[own[a]].Added.Before(kept[own[b]].Added) })
		drop := map[int]bool{}
		for len(own)-len(drop) >= maxPerDevice {
			drop[own[len(drop)]] = true
		}
		if len(drop) > 0 {
			trimmed := kept[:0:0]
			for i, old := range kept {
				if !drop[i] {
					trimmed = append(trimmed, old)
				}
			}
			kept = trimmed
		}
	}
	if len(kept) >= MaxSubscriptions {
		return ErrFull
	}
	s.subs = append(kept, sub)
	if err := s.save(); err != nil {
		s.subs = before
		return fmt.Errorf("%w: %v", ErrNotSaved, err)
	}
	return nil
}

// Remove forgets the subscription with this ID, and reports whether there
// was one.
func (s *Store) Remove(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.subs[:0:0]
	for _, old := range s.subs {
		if old.ID() != id {
			kept = append(kept, old)
		}
	}
	if len(kept) == len(s.subs) {
		return false
	}
	s.subs = kept
	if err := s.save(); err != nil {
		// It is gone from memory, and so is not sent to; it comes
		// back if the agent restarts before the next save works.
		s.log.Warn("cannot save the notification subscriptions", "err", err)
	}
	return true
}

// List returns the subscriptions, oldest first.
func (s *Store) List() []Subscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Subscription{}, s.subs...)
}

// Get returns the subscription with this ID.
func (s *Store) Get(id string) (Subscription, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sub := range s.subs {
		if sub.ID() == id {
			return sub, true
		}
	}
	return Subscription{}, false
}

// clip bounds a name kept with a subscription.
func clip(v string) string {
	const max = 128
	if len(v) <= max {
		return v
	}
	cut := max
	for cut > 0 && v[cut]&0xC0 == 0x80 {
		cut--
	}
	return v[:cut]
}
