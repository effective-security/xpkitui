package ceremony

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plan "github.com/effective-security/xpkitui/internal/ceremony"
	"github.com/effective-security/xpkitui/internal/evidence"
	"github.com/effective-security/xpkitui/internal/ops"
	"github.com/effective-security/xpkitui/internal/tui/kit"
	"github.com/effective-security/xpkitui/internal/tui/screentest"
)

// crlPlan are the CRLs of the plan of the fixture in TestCRLs.
const crlPlan = `
crls:
  - id: root_crl_1
    issuer: root
    valid: 4380h
  - id: root_crl_2
    issuer: root
    last: root_crl_1
    valid: 4380h
    revoke:
      - cert: l1_ca
        reason: superseded
`

// TestCRLs shows the CRLs of a plan, their rehearsal and their steps in a
// signing session.
func TestCRLs(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// a CRL is of a CA that is valid, and the library dates a certificate
	// by the clock of the machine
	f.tweak = func(o *Options) { o.Now = time.Now }
	w := f.made()
	data, err := os.ReadFile(f.planPath())
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.planPath(), append(data, crlPlan...), 0o600))
	w, _ = screentest.Drive(t, w, kit.ShownMsg{})

	m := w.(Model)
	require.Len(t, m.rows, 8)
	w = f.at(w, 7)
	f.golden("crl_plan", w)
	assert.Contains(t, w.(Model).planHint(), "A CRL has every entry of the last one")

	// the rehearsal: enter hands the CRL to Inspect
	w, _ = f.rehearsed(w)
	w, _ = f.press(w, "down", "down", "down", "down", "down", "down", "down")
	f.goldenStable("crl_rehearsal", w)
	w, msgs := f.pressed(w, "enter")
	require.NotNil(t, shown(t, msgs, "Inspect"))
	w, _ = f.press(w, "esc", "s")

	signing := f.sealedRequest()
	w, _ = f.press(w, "t", "a")
	w, _ = screentest.Drive(t, w, kit.PickedMsg{ID: inputsID, Path: signing, Info: describeSession(signing)})
	w, _ = f.press(w, "enter")
	w, _ = f.submit(w, preflightValues(answerYes))
	require.True(t, w.(Model).passed(), f.view(w))
	for {
		at, more := w.(Model).start.steps.next()
		if !more {
			break
		}
		step := w.(Model).start.steps.list[at]
		w, _ = f.press(w, "enter")
		m := w.(Model)
		require.Equal(t, stageStep, m.stage, f.view(w))
		if step.ID == "root_crl_2" {
			require.NotNil(t, m.start.steps.review.CRL)
			f.goldenStable("crl_review", inSession(w))
		}
		if step.Kind == evidence.KindBundle {
			w, _ = f.press(w, "enter")
		} else {
			w, _ = f.typeWord(w, ops.ApprovalWord)
		}
		require.Equal(t, stageResult, w.(Model).stage)
		require.Empty(t, w.(Model).start.steps.failure)
	}
	res := w.(Model).start.steps.result
	require.NotNil(t, res)
	require.IsType(t, &plan.Result{}, res)
	require.NotNil(t, res.Finish.CRL)
	assert.Equal(t, "2", res.Finish.CRL.Number)
	view := f.view(w)
	assert.Contains(t, view, "CRL number")
	assert.Contains(t, w.(Model).start.steps.printed, "Revoked")
}
