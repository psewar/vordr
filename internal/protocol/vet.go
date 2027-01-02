package protocol

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/psewar/vordr/internal/hybrid"
)

// Vetting (design 11.4): before a pip/npm update changes anything, the agent has its whole plan - every name and
// version pip or npm would install, dependencies included - checked against the hub's OSV data. The hub answers
// with a statement it signs like a job, bound to the job and the node, so that nobody between the two can wave a
// flagged version through. The agent installs only a plan the hub vouched for, entry by entry.

// Vet is the hub's statement about one plan.
type Vet struct {
	JobID     string       `json:"job_id"`
	Node      string       `json:"node"`
	Ecosystem string       `json:"ecosystem"`
	Packages  []VetPackage `json:"packages"`
	IssuedAt  time.Time    `json:"issued_at"`
	// Unavailable: the hub cannot vouch, and why - its OSV data for the ecosystem is missing or stale, no update of the
	// host runs, or the request is out of bounds (VetOutOfBounds); Packages is then empty. The agent stops the update
	// whatever the reason (precheck_vetting_unavailable).
	Unavailable string `json:"unavailable,omitempty"`
	// Weighed: what the plan's findings mean against those installed (ADR-0292). Only in the answer to a request that
	// asked for it, and only when an entry is flagged.
	Weighed *Weighing `json:"weighed,omitempty"`
}

// Weighing is the hub's comparison of a plan's known vulnerabilities with those of the location it updates.
type Weighing struct {
	Verdict Verdict `json:"verdict"`
	// New: the findings the verdict rests on, for the result of the run; not every one when there are many.
	New []string `json:"new,omitempty"`
}

// Verdict of a Weighing. The agent installs on VerdictNoWorse and VerdictAccepted alone.
type Verdict string

const (
	VerdictNoWorse  Verdict = "no_worse" // every vulnerability of the plan is at the location already
	VerdictAccepted Verdict = "accepted" // new ones, none worse; a person accepted exactly these
	VerdictDecide   Verdict = "decide"   // new ones, none worse; nobody accepted them yet
	VerdictWorse    Verdict = "worse"    // malware, a worse one, or one the hub cannot compare
)

// VetOutOfBounds: the hub refused the request whole, as a field of it is out of its bound (ADR-0196). It vouches for a
// plan only as the agent sent it, never for a part.
const VetOutOfBounds = "vet_out_of_bounds"

// MaxVetEntryLen bounds the name and the version of an entry of a vet request, in bytes: the hub refuses a longer one,
// and the agent plans none (ADR-0196).
const MaxVetEntryLen = 1024

// VetPackage is one entry of the plan with the OSV entries that apply to it (none: clean).
type VetPackage struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Flagged   []string `json:"flagged,omitempty"`
	Malicious bool     `json:"malicious,omitempty"`
}

// SignedVet travels through the tunnel.
type SignedVet struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

const (
	vetContext = "vordr/vet/v1\x00"
	// MaxVetAge bounds how old a statement may be when the agent uses it.
	MaxVetAge = 5 * time.Minute
)

// SignVet signs a statement with the hub key; sign is the key's signing function, as with SignJob.
func SignVet(v Vet, sign func([]byte) []byte) (SignedVet, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return SignedVet{}, err
	}
	return SignedVet{Payload: payload, Signature: sign(append([]byte(vetContext), payload...))}, nil
}

// VerifyVet checks signature, job, node and age, and returns the statement. ok is false for anything else - a
// statement that does not hold up is treated like none. hubKey is the key the agent expects, Ed25519 alone or hybrid;
// a hybrid key takes only a hybrid signature (ADR-0223).
func VerifyVet(sv SignedVet, hubKey []byte, node, jobID string, now time.Time) (Vet, bool) {
	if !hybrid.Verify(hubKey, append([]byte(vetContext), sv.Payload...), sv.Signature) {
		return Vet{}, false
	}
	var v Vet
	dec := json.NewDecoder(bytes.NewReader(sv.Payload))
	dec.DisallowUnknownFields()
	if dec.Decode(&v) != nil || v.JobID != jobID || v.Node != node {
		return Vet{}, false
	}
	if age := now.Sub(v.IssuedAt); age > MaxVetAge || age < -MaxClockSkew {
		return Vet{}, false
	}
	return v, true
}

// Covers reports whether the statement names exactly every entry of the plan, as name and version - an entry it
// leaves out has not been vetted.
func (v Vet) Covers(plan []VetPackage) bool {
	have := map[[2]string]bool{}
	for _, p := range v.Packages {
		have[[2]string{p.Name, p.Version}] = true
	}
	for _, p := range plan {
		if !have[[2]string{p.Name, p.Version}] {
			return false
		}
	}
	return len(v.Packages) == len(plan)
}
