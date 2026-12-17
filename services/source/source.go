// Package source defines the interfaces the UI uses to read snapshots,
// lazy details, and process actions. Both the local services and the remote
// SSH client implement these interfaces.
package source

import (
	"context"
	"time"

	"github.com/cookiengineer/procexp/models"
)

// SnapshotSource provides process snapshots and chart histories.
type SnapshotSource interface {
	Snapshot() *models.Snapshot
	SampleOnce()
	History(identity models.ProcessIdentity) *models.ProcessHistory
	SystemHistory() *models.SystemHistory
}

// DetailSource loads the lazy detail tabs for one process.
type DetailSource interface {
	Load(ctx context.Context, record models.ProcessRecord, parent *models.ProcessRecord) models.ProcessDetails
}

// ActionSource performs process-control actions.
type ActionSource interface {
	Terminate(identity models.ProcessIdentity) error
	Kill(identity models.ProcessIdentity) error
	Suspend(identity models.ProcessIdentity) error
	Resume(identity models.ProcessIdentity) error
}

// ConnectionStatus may be implemented by sources that can lose their backing
// connection. When frozen is true the UI should keep the last snapshot and
// display the error instead of treating it as live data.
type ConnectionStatus interface {
	ConnectionError() error
	LastReceived() time.Time
}
