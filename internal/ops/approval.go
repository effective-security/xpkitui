package ops

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
)

// ApprovalWord is the word the operator types before a key of a provider
// signs. It is compared without regard to case, and nothing else approves.
const ApprovalWord = "approve"

// ErrNotApproved is the cause when an operation in which a key signs is
// called without the approval of its request: none was given, the word
// was not typed, the approval is of another request, or it was used
// already.
var ErrNotApproved = errors.New("the signature is not approved")

// Signing is the request of an operation in which a key of a provider
// signs: CreateCSRRequest, CreateRootRequest, SignCSRRequest and
// SignCRLRequest. Only a request of this package is one.
type Signing interface {
	// Operation names the operation, for the operator and for the record
	// of an approval: "create a certificate request".
	Operation() string
	// canonical returns the request as its digest takes it: the request
	// itself, or nil for a request that is nil.
	canonical() any
}

// signed is what the digest of a request is made of.
type signed struct {
	Operation string `json:"operation"`
	Request   any    `json:"request"`
}

// badText returns a string of v, at any depth, that is not valid UTF-8,
// and whether there is one.
func badText(v reflect.Value) (string, bool) {
	switch v.Kind() {
	case reflect.String:
		if text := v.String(); !utf8.ValidString(text) {
			return text, true
		}
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			return badText(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if text, bad := badText(v.Field(i)); bad {
				return text, true
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if text, bad := badText(v.Index(i)); bad {
				return text, true
			}
		}
	case reflect.Map:
		for entry := v.MapRange(); entry.Next(); {
			if text, bad := badText(entry.Key()); bad {
				return text, true
			}
			if text, bad := badText(entry.Value()); bad {
				return text, true
			}
		}
	}
	return "", false
}

// checkText reports a request with text that is not valid UTF-8: a path, a
// name or a label. JSON has no such text, so two requests that differ only
// there would have one digest, and the approval of one would be the
// approval of the other.
func checkText(req any) error {
	if text, bad := badText(reflect.ValueOf(req)); bad {
		return errors.Errorf("%q is not valid UTF-8: such a path or name can not be approved", text)
	}
	return nil
}

// Digest returns the SHA-256, in hex, of a request: of its operation and
// every one of its parameters, the digests of its input files included, as
// JSON. An approval is given for this value, and a ceremony records it. A
// request that is nil has no digest, and neither has one with text that is
// not valid UTF-8 (checkText).
func Digest(req Signing) string {
	if req == nil {
		return ""
	}
	body := req.canonical()
	if body == nil {
		return ""
	}
	if checkText(body) != nil {
		return ""
	}
	raw, err := json.Marshal(signed{
		Operation: req.Operation(),
		Request:   body,
	})
	if err != nil {
		// a request has strings, numbers and lists of them: not reached
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Approval is the approval of one request, for one call. The zero value
// approves nothing. A copy is the same approval: the call that uses one
// uses up the other.
type Approval struct {
	digest string
	// spent is set by the call the approval was given to.
	spent *atomic.Bool
}

// Approve returns the approval of req when word is ApprovalWord, in any
// case. Anything else, a word with a space around it included, is
// ErrNotApproved.
//
// An approval belongs to the request as it is now: a request that is
// changed afterwards is another request. It is good for one call of the
// operation, whether the call succeeds or not: a second attempt needs the
// word again.
func Approve(req Signing, word string) (Approval, error) {
	digest := Digest(req)
	if digest == "" {
		return Approval{}, errors.Wrap(ErrNotApproved, "no request")
	}
	if !strings.EqualFold(word, ApprovalWord) {
		return Approval{}, errors.Wrapf(ErrNotApproved, "the word %q was not typed", ApprovalWord)
	}
	return Approval{
		digest: digest,
		spent:  new(atomic.Bool),
	}, nil
}

// Digest returns the digest of the request the approval was given for; a
// ceremony records it. It is empty for the zero value.
func (a Approval) Digest() string {
	return a.digest
}

// Check reports whether a call with req can use the approval: it was
// given for req and was not used. It uses nothing up, so a ceremony
// records an approval before the call that spends it.
func (a Approval) Check(req Signing) error {
	if a.spent == nil || a.digest == "" {
		return errors.Wrapf(ErrNotApproved, "%s", req.Operation())
	}
	if a.digest != Digest(req) {
		return errors.Wrapf(ErrNotApproved, "%s: the approval is of another request", req.Operation())
	}
	if a.spent.Load() {
		return errors.Wrapf(ErrNotApproved, "%s: the approval was used already", req.Operation())
	}
	return nil
}

// spend uses the approval for a call with req. It fails with
// ErrNotApproved when the approval is the zero value, was given for
// another request, or was used before.
func (a Approval) spend(req Signing) error {
	if err := a.Check(req); err != nil {
		return err
	}
	if !a.spent.CompareAndSwap(false, true) {
		return errors.Wrapf(ErrNotApproved, "%s: the approval was used already", req.Operation())
	}
	return nil
}
