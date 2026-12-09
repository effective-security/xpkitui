package form

import (
	"maps"
	"sync"
)

// Values are the values of a form by the keys of its fields.
type Values map[string]string

// store has the values of a form. huh computes the options of a field in a
// command, on another goroutine than Update, so every access is locked.
type store struct {
	mu     sync.Mutex
	values map[string]string
	// changes counts, for the key of a field, the changes of the other
	// fields: huh computes the options of a field again when its number
	// changed. It is read and written by Update only.
	changes map[string]*int
}

func newStore(spec Spec) *store {
	s := &store{
		values:  map[string]string{},
		changes: map[string]*int{},
	}
	for _, page := range spec.Pages {
		for _, field := range page.Fields {
			s.values[field.Key] = field.Value
			s.changes[field.Key] = new(int)
		}
	}
	return s
}

func (s *store) get(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values[key]
}

func (s *store) set(key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.values[key] == value {
		return
	}
	s.values[key] = value
	for other, n := range s.changes {
		if other != key {
			*n++
		}
	}
}

// snapshot returns a copy of the values.
func (s *store) snapshot() Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.values)
}

// accessor gives huh one value of the store.
type accessor struct {
	store *store
	key   string
}

// Get returns the value.
func (a accessor) Get() string {
	return a.store.get(a.key)
}

// Set changes the value.
func (a accessor) Set(value string) {
	a.store.set(a.key, value)
}
