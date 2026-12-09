package screentest

import (
	"reflect"
	"strings"
)

// Holds returns where a secret can be reached from a value: the paths of
// the strings, byte slices and rune slices that contain it, found through
// pointers, interfaces, structs with their unexported fields, slices,
// arrays and maps. A test of a workspace that is given a PIN uses it to
// show that the model does not keep the PIN after it has handed it on.
//
// What a function has captured is not seen. skip are pointers that are not
// followed: what the workspace was given and does not own, such as the
// manager of the providers, whose token has to know its PIN.
func Holds(v any, secret string, skip ...any) []string {
	s := search{
		secret: secret,
		seen:   map[visit]bool{},
	}
	for _, p := range skip {
		if rv := reflect.ValueOf(p); rv.Kind() == reflect.Pointer && !rv.IsNil() {
			s.seen[visit{at: rv.Pointer(), of: rv.Type()}] = true
		}
	}
	s.walk(reflect.ValueOf(v), "")
	return s.found
}

// visit is a place the search was at: an address, as a type. One address
// is the place of a struct and of its first field.
type visit struct {
	at uintptr
	of reflect.Type
}

// search looks for a secret in a value.
type search struct {
	secret string
	seen   map[visit]bool
	found  []string
}

// again reports whether the search was at the place v points to, and notes
// the place.
func (s *search) again(v reflect.Value) bool {
	place := visit{at: v.Pointer(), of: v.Type()}
	if s.seen[place] {
		return true
	}
	s.seen[place] = true
	return false
}

// note keeps the path of a text that contains the secret.
func (s *search) note(text, path string) {
	if strings.Contains(text, s.secret) {
		s.found = append(s.found, path)
	}
}

// walk looks at a value and at everything it leads to.
func (s *search) walk(v reflect.Value, path string) {
	switch v.Kind() {
	case reflect.String:
		s.note(v.String(), path)

	case reflect.Pointer:
		if !v.IsNil() && !s.again(v) {
			s.walk(v.Elem(), path)
		}

	case reflect.Interface:
		if !v.IsNil() {
			s.walk(v.Elem(), path)
		}

	case reflect.Struct:
		for i := range v.NumField() {
			s.walk(v.Field(i), path+"."+v.Type().Field(i).Name)
		}

	case reflect.Map:
		if v.IsNil() || s.again(v) {
			return
		}
		for iter := v.MapRange(); iter.Next(); {
			name := path + "[]"
			if iter.Key().Kind() == reflect.String {
				name = path + "[" + iter.Key().String() + "]"
			}
			s.walk(iter.Key(), name)
			s.walk(iter.Value(), name)
		}

	case reflect.Slice:
		if v.IsNil() {
			return
		}
		s.items(v, path)

	case reflect.Array:
		s.items(v, path)
	}
}

// items looks at the elements of a slice or an array. Bytes and runes are
// read together, as the text they are.
func (s *search) items(v reflect.Value, path string) {
	switch v.Type().Elem().Kind() {
	case reflect.Uint8:
		text := make([]byte, v.Len())
		for i := range text {
			text[i] = byte(v.Index(i).Uint())
		}
		s.note(string(text), path)
	case reflect.Int32:
		text := make([]rune, v.Len())
		for i := range text {
			text[i] = rune(v.Index(i).Int())
		}
		s.note(string(text), path)
	default:
		for i := range v.Len() {
			s.walk(v.Index(i), path+"[]")
		}
	}
}
