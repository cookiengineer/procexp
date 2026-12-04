package models

// AccessLevel describes how much of a process the current user is allowed to
// inspect. Linux exposes different procfs files to different users, so every
// process carries its own access state instead of the app assuming a global
// privilege level.
type AccessLevel uint8

const (
	AccessUnknown AccessLevel = iota
	AccessFull
	AccessPartial
	AccessDenied
)

func (a AccessLevel) String() string {
	switch a {
	case AccessFull:
		return "full"
	case AccessPartial:
		return "partial"
	case AccessDenied:
		return "denied"
	default:
		return "unknown"
	}
}

// FieldAvailability records why a particular field is missing. This is shown
// in the UI so that a restricted process is never confused with a process that
// genuinely reports zero usage.
type FieldAvailability struct {
	Available bool
	Reason    string
}
