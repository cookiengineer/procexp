// Package processdetails builds the live tabbed inspector for one process.
package processdetails

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cookiengineer/procexp/bindings/gtk4"
	"github.com/cookiengineer/procexp/models"
	"github.com/cookiengineer/procexp/services/source"
)

type Window struct {
	window  *gtk4.Window
	record  models.ProcessRecord
	monitor source.SnapshotSource
	service source.DetailSource
	actions source.ActionSource
	target  string
	onClose func(models.ProcessIdentity)

	timer   uint
	closed  bool
	loading bool
	latest  models.ProcessDetails

	stack *gtk4.Stack

	summaryTable     *gtk4.Table
	summaryCPU       *gtk4.HistoryGraph
	summaryMemory    *gtk4.HistoryGraph
	summaryDisk      *gtk4.HistoryGraph
	summaryNetwork   *gtk4.HistoryGraph
	summaryHistogram *gtk4.BarChart
	memoryChart      *gtk4.BarChart

	performanceCPU      *gtk4.HistoryGraph
	performanceMemory   *gtk4.HistoryGraph
	performanceDisk     *gtk4.HistoryGraph
	performanceNetwork  *gtk4.HistoryGraph
	performanceCounters *gtk4.Table

	memoryMappings    *gtk4.Table
	threads           *gtk4.Table
	files             *gtk4.Table
	modules           *gtk4.Table
	dependencies      *gtk4.Table
	environment       *gtk4.Table
	environmentBanner *gtk4.Label
	revealSecrets     *gtk4.CheckButton
	sockets           *gtk4.Table
	security          *gtk4.Table
	actionStatus      *gtk4.Label
}

func NewWindow(parent *gtk4.Window, record models.ProcessRecord, sampler source.SnapshotSource, service source.DetailSource, actionService source.ActionSource, target string, onClose func(models.ProcessIdentity)) *Window {
	window := &Window{
		record:  record,
		monitor: sampler,
		service: service,
		actions: actionService,
		target:  target,
		onClose: onClose,
	}
	window.build(parent)
	window.refresh()
	window.timer = gtk4.TimeoutAdd(1000, window.refresh)
	return window
}

func (w *Window) build(parent *gtk4.Window) {
	w.window = gtk4.WindowNew()
	title := fmt.Sprintf("%s (%d)", w.record.Name, w.record.Identity.PID)
	if w.target != "" {
		title += " — " + w.target
	}
	w.window.SetTitle(title)
	w.window.SetDefaultSize(1240, 860)
	w.window.SetTransientFor(parent)

	header := gtk4.HeaderBarNew()
	w.stack = gtk4.StackNew()
	w.stack.SetTransitionType(gtk4.StackTransitionCrossfade)
	w.stack.SetTransitionDuration(120)
	switcher := gtk4.StackSwitcherNew()
	switcher.SetStack(w.stack)
	header.SetTitleWidget(&switcher.Widget)

	// Do not offer process-control actions for procexp itself. Suspending or
	// killing the inspector would only freeze or terminate the UI.
	if w.target != "" || w.record.Identity.PID != int32(os.Getpid()) {
		suspendButton := gtk4.ButtonNewWithLabel("Suspend")
		suspendButton.OnClicked(func() {
			if w.actions != nil {
				w.applyAction("Suspend", w.actions.Suspend)
			}
		})
		header.PackEnd(&suspendButton.Widget)
		resumeButton := gtk4.ButtonNewWithLabel("Resume")
		resumeButton.OnClicked(func() {
			if w.actions != nil {
				w.applyAction("Resume", w.actions.Resume)
			}
		})
		header.PackEnd(&resumeButton.Widget)
		killButton := gtk4.ButtonNewWithLabel("Kill")
		killButton.OnClicked(func() {
			if w.actions != nil {
				w.confirmAction("Kill process?", "Send SIGKILL to this process? Unsaved data will be lost.", "Kill", w.actions.Kill)
			}
		})
		header.PackEnd(&killButton.Widget)
	}
	w.window.SetTitlebar(header)

	content := gtk4.BoxNew(gtk4.OrientationVertical, 0)
	content.Append(&w.stack.Widget)
	w.stack.SetVExpand(true)
	w.stack.SetHExpand(true)
	w.actionStatus = gtk4.LabelNew("")
	w.actionStatus.SetXAlign(0)
	w.actionStatus.SetMarginStart(10)
	w.actionStatus.SetMarginEnd(10)
	w.actionStatus.SetMarginTop(2)
	w.actionStatus.SetMarginBottom(2)
	content.Append(&w.actionStatus.Widget)
	w.window.SetChild(&content.Widget)

	w.buildSummaryTab()
	w.buildPerformanceTab()
	w.buildMemoryTab()
	w.buildThreadsTab()
	w.buildFilesTab()
	w.buildLibrariesTab()
	w.buildEnvironmentTab()
	w.buildNetworkTab()
	w.buildSecurityTab()

	w.window.OnCloseRequest(func() bool {
		w.closed = true
		if w.timer != 0 {
			gtk4.TimeoutRemove(w.timer)
			w.timer = 0
		}
		if w.onClose != nil {
			w.onClose(w.record.Identity)
		}
		return false
	})
}

func (w *Window) buildSummaryTab() {
	box := gtk4.BoxNew(gtk4.OrientationVertical, 8)
	box.SetMarginStart(8)
	box.SetMarginEnd(8)
	box.SetMarginTop(8)
	box.SetMarginBottom(8)
	box.SetVExpand(true)

	w.summaryTable = gtk4.TableNew()
	w.summaryTable.SetColumns([]gtk4.TableColumn{{Title: "Field", MinimumWidth: 180}, {Title: "Value", MinimumWidth: 700}})
	w.summaryTable.SetSizeRequest(-1, 280)
	box.Append(&w.summaryTable.Widget)

	graphs := gtk4.BoxNew(gtk4.OrientationHorizontal, 8)
	graphs.SetHomogeneous(true)
	w.summaryCPU = gtk4.HistoryGraphNew()
	w.summaryCPU.SetTitle("CPU history")
	w.summaryCPU.SetHExpand(true)
	w.summaryCPU.SetSizeRequest(300, 100)
	graphs.Append(&w.summaryCPU.Widget)
	w.summaryMemory = gtk4.HistoryGraphNew()
	w.summaryMemory.SetTitle("Memory history")
	w.summaryMemory.SetHExpand(true)
	w.summaryMemory.SetSizeRequest(300, 100)
	graphs.Append(&w.summaryMemory.Widget)
	box.Append(&graphs.Widget)

	ioGraphs := gtk4.BoxNew(gtk4.OrientationHorizontal, 8)
	ioGraphs.SetHomogeneous(true)
	w.summaryDisk = gtk4.HistoryGraphNew()
	w.summaryDisk.SetTitle("Disk I/O history")
	w.summaryDisk.SetHExpand(true)
	w.summaryDisk.SetSizeRequest(300, 100)
	ioGraphs.Append(&w.summaryDisk.Widget)
	w.summaryNetwork = gtk4.HistoryGraphNew()
	w.summaryNetwork.SetTitle("Network history")
	w.summaryNetwork.SetHExpand(true)
	w.summaryNetwork.SetSizeRequest(300, 100)
	ioGraphs.Append(&w.summaryNetwork.Widget)
	box.Append(&ioGraphs.Widget)

	w.summaryHistogram = gtk4.BarChartNew()
	w.summaryHistogram.SetHExpand(true)
	w.summaryHistogram.SetSizeRequest(600, 200)
	box.Append(&w.summaryHistogram.Widget)

	w.stack.AddTitled(&box.Widget, "summary", "Summary")
}

func (w *Window) buildPerformanceTab() {
	box := gtk4.BoxNew(gtk4.OrientationVertical, 8)
	box.SetMarginStart(8)
	box.SetMarginEnd(8)
	box.SetMarginTop(8)
	box.SetMarginBottom(8)
	box.SetVExpand(true)

	graphs := gtk4.BoxNew(gtk4.OrientationHorizontal, 8)
	graphs.SetHomogeneous(true)
	w.performanceCPU = gtk4.HistoryGraphNew()
	w.performanceCPU.SetTitle("CPU %")
	w.performanceCPU.SetSizeRequest(280, 120)
	graphs.Append(&w.performanceCPU.Widget)
	w.performanceMemory = gtk4.HistoryGraphNew()
	w.performanceMemory.SetTitle("Memory")
	w.performanceMemory.SetSizeRequest(280, 120)
	graphs.Append(&w.performanceMemory.Widget)
	box.Append(&graphs.Widget)

	graphs2 := gtk4.BoxNew(gtk4.OrientationHorizontal, 8)
	graphs2.SetHomogeneous(true)
	w.performanceDisk = gtk4.HistoryGraphNew()
	w.performanceDisk.SetTitle("Disk I/O")
	w.performanceDisk.SetSizeRequest(280, 120)
	graphs2.Append(&w.performanceDisk.Widget)
	w.performanceNetwork = gtk4.HistoryGraphNew()
	w.performanceNetwork.SetTitle("Network")
	w.performanceNetwork.SetSizeRequest(280, 120)
	graphs2.Append(&w.performanceNetwork.Widget)
	box.Append(&graphs2.Widget)

	w.performanceCounters = gtk4.TableNew()
	w.performanceCounters.SetColumns([]gtk4.TableColumn{{Title: "Counter", MinimumWidth: 260}, {Title: "Value", MinimumWidth: 700}})
	w.performanceCounters.SetVExpand(true)
	box.Append(&w.performanceCounters.Widget)
	w.stack.AddTitled(&box.Widget, "performance", "Performance")
}

func (w *Window) buildMemoryTab() {
	box := gtk4.BoxNew(gtk4.OrientationVertical, 8)
	box.SetMarginStart(8)
	box.SetMarginEnd(8)
	box.SetMarginTop(8)
	box.SetMarginBottom(8)
	box.SetVExpand(true)
	w.memoryChart = gtk4.BarChartNew()
	w.memoryChart.SetHExpand(true)
	w.memoryChart.SetSizeRequest(600, 240)
	box.Append(&w.memoryChart.Widget)
	w.memoryMappings = gtk4.TableNew()
	w.memoryMappings.SetColumns([]gtk4.TableColumn{
		{Title: "Start", MinimumWidth: 120},
		{Title: "End", MinimumWidth: 120},
		{Title: "Perms", MinimumWidth: 70},
		{Title: "Size", MinimumWidth: 90},
		{Title: "RSS", MinimumWidth: 90},
		{Title: "PSS", MinimumWidth: 90},
		{Title: "Swap", MinimumWidth: 90},
		{Title: "Path", MinimumWidth: 420},
	})
	w.memoryMappings.SetVExpand(true)
	box.Append(&w.memoryMappings.Widget)
	w.stack.AddTitled(&box.Widget, "memory", "Memory")
}

func (w *Window) buildThreadsTab() {
	box := gtk4.BoxNew(gtk4.OrientationVertical, 0)
	box.SetVExpand(true)
	w.threads = gtk4.TableNew()
	w.threads.SetColumns([]gtk4.TableColumn{
		{Title: "TID", MinimumWidth: 80},
		{Title: "Name", MinimumWidth: 180},
		{Title: "State", MinimumWidth: 70},
		{Title: "CPU %", MinimumWidth: 80},
		{Title: "CPU Time", MinimumWidth: 100},
		{Title: "Nice", MinimumWidth: 60},
		{Title: "Priority", MinimumWidth: 80},
		{Title: "Policy", MinimumWidth: 80},
		{Title: "CPU", MinimumWidth: 60},
		{Title: "Wait Channel", MinimumWidth: 180},
	})
	w.threads.SetVExpand(true)
	box.Append(&w.threads.Widget)
	w.stack.AddTitled(&box.Widget, "threads", "Threads")
}

func (w *Window) buildFilesTab() {
	box := gtk4.BoxNew(gtk4.OrientationVertical, 0)
	box.SetVExpand(true)
	w.files = gtk4.TableNew()
	w.files.SetColumns([]gtk4.TableColumn{
		{Title: "FD", MinimumWidth: 60},
		{Title: "Status", MinimumWidth: 80},
		{Title: "Type", MinimumWidth: 90},
		{Title: "Target", MinimumWidth: 480},
		{Title: "Access", MinimumWidth: 100},
		{Title: "Offset", MinimumWidth: 100},
		{Title: "Size", MinimumWidth: 100},
		{Title: "First Seen", MinimumWidth: 150},
		{Title: "Last Seen", MinimumWidth: 150},
	})
	w.files.SetVExpand(true)
	box.Append(&w.files.Widget)
	w.stack.AddTitled(&box.Widget, "files", "Open Files")
}

func (w *Window) buildLibrariesTab() {
	box := gtk4.BoxNew(gtk4.OrientationVertical, 8)
	box.SetMarginStart(8)
	box.SetMarginEnd(8)
	box.SetMarginTop(8)
	box.SetMarginBottom(8)
	box.SetVExpand(true)
	w.modules = gtk4.TableNew()
	w.modules.SetColumns([]gtk4.TableColumn{
		{Title: "Module", MinimumWidth: 180},
		{Title: "Size", MinimumWidth: 90},
		{Title: "Type", MinimumWidth: 90},
		{Title: "Build ID", MinimumWidth: 180},
		{Title: "SONAME", MinimumWidth: 160},
		{Title: "Path", MinimumWidth: 400},
		{Title: "Parse Note", MinimumWidth: 200},
	})
	w.modules.SetSizeRequest(-1, 320)
	box.Append(&w.modules.Widget)
	w.dependencies = gtk4.TableNew()
	w.dependencies.SetColumns([]gtk4.TableColumn{
		{Title: "From", MinimumWidth: 240},
		{Title: "To", MinimumWidth: 260},
		{Title: "Kind", MinimumWidth: 100},
		{Title: "Resolved", MinimumWidth: 80},
		{Title: "Note", MinimumWidth: 320},
	})
	w.dependencies.SetVExpand(true)
	box.Append(&w.dependencies.Widget)
	w.stack.AddTitled(&box.Widget, "libraries", "Shared Libraries")
}

func (w *Window) buildEnvironmentTab() {
	box := gtk4.BoxNew(gtk4.OrientationVertical, 6)
	box.SetMarginStart(8)
	box.SetMarginEnd(8)
	box.SetMarginTop(8)
	box.SetMarginBottom(8)
	box.SetVExpand(true)
	environmentHeader := gtk4.BoxNew(gtk4.OrientationHorizontal, 8)
	w.environmentBanner = gtk4.LabelNew("")
	w.environmentBanner.SetXAlign(0)
	w.environmentBanner.SetWrap(true)
	w.environmentBanner.SetHExpand(true)
	environmentHeader.Append(&w.environmentBanner.Widget)
	w.revealSecrets = gtk4.CheckButtonNewWithLabel("Reveal secrets")
	w.revealSecrets.OnToggled(w.refresh)
	environmentHeader.Append(&w.revealSecrets.Widget)
	box.Append(&environmentHeader.Widget)
	w.environment = gtk4.TableNew()
	w.environment.SetColumns([]gtk4.TableColumn{
		{Title: "Name", MinimumWidth: 220},
		{Title: "Value", MinimumWidth: 500},
		{Title: "Severity", MinimumWidth: 90},
		{Title: "Reason", MinimumWidth: 400},
	})
	w.environment.SetVExpand(true)
	box.Append(&w.environment.Widget)
	w.stack.AddTitled(&box.Widget, "environment", "Environment")
}

func (w *Window) buildNetworkTab() {
	box := gtk4.BoxNew(gtk4.OrientationVertical, 0)
	box.SetVExpand(true)
	w.sockets = gtk4.TableNew()
	w.sockets.SetColumns([]gtk4.TableColumn{
		{Title: "Proto", MinimumWidth: 80},
		{Title: "State", MinimumWidth: 110},
		{Title: "Local", MinimumWidth: 220},
		{Title: "Remote", MinimumWidth: 220},
		{Title: "Inode", MinimumWidth: 100},
		{Title: "RX Queue", MinimumWidth: 90},
		{Title: "TX Queue", MinimumWidth: 90},
		{Title: "RX/s", MinimumWidth: 90},
		{Title: "TX/s", MinimumWidth: 90},
	})
	w.sockets.SetVExpand(true)
	box.Append(&w.sockets.Widget)
	w.stack.AddTitled(&box.Widget, "network", "Network")
}

func (w *Window) buildSecurityTab() {
	box := gtk4.BoxNew(gtk4.OrientationVertical, 0)
	box.SetVExpand(true)
	w.security = gtk4.TableNew()
	w.security.SetColumns([]gtk4.TableColumn{{Title: "Field", MinimumWidth: 240}, {Title: "Value", MinimumWidth: 800}})
	w.security.SetVExpand(true)
	box.Append(&w.security.Widget)
	w.stack.AddTitled(&box.Widget, "security", "Security")
}

func (w *Window) Present() {
	w.window.Present()
}

func (w *Window) applyAction(name string, operation func(models.ProcessIdentity) error) {
	if w.actions == nil {
		w.actionStatus.SetText("Process actions are unavailable")
		return
	}
	if err := operation(w.record.Identity); err != nil {
		w.actionStatus.SetText(fmt.Sprintf("%s failed: %v", name, err))
		return
	}
	if w.target != "" {
		w.actionStatus.SetText(fmt.Sprintf("%s sent to PID %d on %s", name, w.record.Identity.PID, w.target))
		return
	}
	w.actionStatus.SetText(fmt.Sprintf("%s sent to PID %d", name, w.record.Identity.PID))
}

func (w *Window) confirmAction(title, message, confirmLabel string, operation func(models.ProcessIdentity) error) {
	dialog := gtk4.WindowNew()
	dialog.SetTitle(title)
	dialog.SetModal(true)
	dialog.SetTransientFor(w.window)
	dialog.SetDefaultSize(420, 170)
	box := gtk4.BoxNew(gtk4.OrientationVertical, 12)
	box.SetMarginStart(16)
	box.SetMarginEnd(16)
	box.SetMarginTop(16)
	box.SetMarginBottom(16)
	label := gtk4.LabelNew(message)
	label.SetWrap(true)
	label.SetXAlign(0)
	box.Append(&label.Widget)
	buttons := gtk4.BoxNew(gtk4.OrientationHorizontal, 8)
	buttons.SetHomogeneous(true)
	cancel := gtk4.ButtonNewWithLabel("Cancel")
	cancel.OnClicked(func() { dialog.Close() })
	buttons.Append(&cancel.Widget)
	confirm := gtk4.ButtonNewWithLabel(confirmLabel)
	confirm.OnClicked(func() {
		dialog.Close()
		w.applyAction(confirmLabel, operation)
	})
	buttons.Append(&confirm.Widget)
	box.Append(&buttons.Widget)
	dialog.SetChild(&box.Widget)
	dialog.Present()
}

func (w *Window) refresh() {
	if w.closed || w.loading {
		return
	}
	snapshot := w.monitor.Snapshot()
	if snapshot == nil {
		return
	}
	record, ok := snapshot.Processes[w.record.Identity]
	if ok {
		w.record = record
	}
	var parent *models.ProcessRecord
	if record.ParentPID != 0 {
		if parentRecord, found := snapshot.ProcessByPID(record.ParentPID); found {
			parent = &parentRecord
		}
	}
	w.loading = true
	identity := w.record.Identity
	go func() {
		loaded := w.service.Load(context.Background(), record, parent)
		gtk4.IdleAdd(func() {
			w.loading = false
			if w.closed || w.record.Identity != identity {
				return
			}
			w.latest = loaded
			w.record = record
			title := fmt.Sprintf("%s (%d)", w.record.Name, w.record.Identity.PID)
			if w.target != "" {
				title += " — " + w.target
			}
			w.window.SetTitle(title)
			w.fillSummary()
			w.fillPerformance()
			w.fillMemory()
			w.fillThreads()
			w.fillFiles()
			w.fillLibraries()
			w.fillEnvironment()
			w.fillSockets()
			w.fillSecurity()
		})
	}()
}

func (w *Window) fillSummary() {
	record := w.latest.Summary.Record
	if record.Identity.PID == 0 {
		record = w.record
	}
	rows := [][]string{
		{"Name", record.Name},
		{"PID", fmt.Sprintf("%d", record.Identity.PID)},
		{"Parent PID", fmt.Sprintf("%d", record.ParentPID)},
		{"User", record.UserName},
		{"Group", record.GroupName},
		{"State", record.State},
		{"Command Line", models.SanitizeDisplay(record.CommandLine)},
		{"Started", formatTime(record.StartedAt)},
		{"Uptime", formatUptime(record.StartedAt)},
		{"Executable", record.ExecutablePath},
		{"Working Directory", record.WorkingDirectory},
		{"Root Directory", record.RootDirectory},
		{"Cgroup", w.latest.Summary.CgroupPath},
		{"Container", formatBool(w.latest.Summary.Container)},
		{"CPU", fmt.Sprintf("%.1f%% · %s", record.CPU.Percent, models.FormatDurationShort(record.CPU.Total))},
		{"Memory", fmt.Sprintf("RSS %s · virtual %s · swap %s", models.FormatBytes(record.Memory.ResidentBytes), models.FormatBytes(record.Memory.VirtualBytes), models.FormatBytes(record.Memory.SwapBytes))},
		{"Threads", fmt.Sprintf("%d", record.ThreadCount)},
		{"File Descriptors", formatOptionalCount(record.FileDescriptorCount, record.FileDescriptorCountAvailable)},
		{"Disk I/O", fmt.Sprintf("read %s/s · write %s/s", models.FormatBytes(uint64(record.Disk.ReadBytesPerSecond)), models.FormatBytes(uint64(record.Disk.WriteBytesPerSecond)))},
		{"Network", formatNetwork(record.Network)},
		{"Access", record.Access.String()},
	}
	w.summaryTable.SetRows(rows)
	w.summaryCPU.SetValueText(fmt.Sprintf("%.1f %%", record.CPU.Percent))
	w.summaryMemory.SetValueText("RSS " + models.FormatMebibytes(record.Memory.ResidentBytes))
	w.summaryDisk.SetValueText(models.FormatDiskRates(record.Disk.ReadBytesPerSecond, record.Disk.WriteBytesPerSecond))
	w.summaryNetwork.SetValueText(models.FormatNetworkRates(record.Network.ReceivePerSecond, record.Network.SendPerSecond))
	w.summaryHistogram.SetValueText("RSS " + models.FormatMebibytes(record.Memory.ResidentBytes))
	history := w.monitor.History(record.Identity)
	if history != nil {
		w.summaryCPU.SetMax(100)
		w.summaryCPU.SetSeries(0, history.CPUPercent.Values())
		memoryValues := history.ResidentBytes.Values()
		w.summaryMemory.SetMax(autoMaximum(memoryValues, 1))
		w.summaryMemory.SetSeries(0, memoryValues)
		readValues := history.ReadBytesPerSecond.Values()
		writeValues := history.WriteBytesPerSecond.Values()
		w.summaryDisk.SetMax(autoMaximum(append(append([]float64{}, readValues...), writeValues...), 1))
		w.summaryDisk.SetSeries(0, readValues)
		w.summaryDisk.SetSeries(1, writeValues)
		receiveValues := history.ReceiveBytesPerSecond.Values()
		sendValues := history.SendBytesPerSecond.Values()
		w.summaryNetwork.SetMax(autoMaximum(append(append([]float64{}, receiveValues...), sendValues...), 1))
		w.summaryNetwork.SetSeries(0, receiveValues)
		w.summaryNetwork.SetSeries(1, sendValues)
	}
	w.summaryHistogram.SetData(histogramLabels(w.latest.Memory.Histogram), histogramValues(w.latest.Memory.Histogram))
}

func (w *Window) fillPerformance() {
	record := w.latest.Summary.Record
	history := w.monitor.History(record.Identity)
	w.performanceCPU.SetValueText(fmt.Sprintf("%.1f %%", record.CPU.Percent))
	w.performanceMemory.SetValueText("RSS " + models.FormatMebibytes(record.Memory.ResidentBytes))
	w.performanceDisk.SetValueText(models.FormatDiskRates(record.Disk.ReadBytesPerSecond, record.Disk.WriteBytesPerSecond))
	w.performanceNetwork.SetValueText(models.FormatNetworkRates(record.Network.ReceivePerSecond, record.Network.SendPerSecond))
	if history != nil {
		w.performanceCPU.SetMax(100)
		w.performanceCPU.SetSeries(0, history.CPUPercent.Values())
		memoryValues := history.ResidentBytes.Values()
		w.performanceMemory.SetMax(autoMaximum(memoryValues, 1))
		w.performanceMemory.SetSeries(0, memoryValues)
		readValues := history.ReadBytesPerSecond.Values()
		writeValues := history.WriteBytesPerSecond.Values()
		w.performanceDisk.SetMax(autoMaximum(append(append([]float64{}, readValues...), writeValues...), 1))
		w.performanceDisk.SetSeries(0, readValues)
		w.performanceDisk.SetSeries(1, writeValues)
		receiveValues := history.ReceiveBytesPerSecond.Values()
		sendValues := history.SendBytesPerSecond.Values()
		w.performanceNetwork.SetMax(autoMaximum(append(append([]float64{}, receiveValues...), sendValues...), 1))
		w.performanceNetwork.SetSeries(0, receiveValues)
		w.performanceNetwork.SetSeries(1, sendValues)
	}
	rows := [][]string{
		{"CPU ticks (user/system)", fmt.Sprintf("%d / %d", record.CPU.UserTicks, record.CPU.SystemTicks)},
		{"CPU time (self)", models.FormatDurationShort(record.CPU.Total)},
		{"CPU time (children)", fmt.Sprintf("%d ticks", record.CPU.ChildUserTicks+record.CPU.ChildSystemTicks)},
		{"Minor page faults", fmt.Sprintf("%d", record.Memory.MinorPageFaults)},
		{"Major page faults", fmt.Sprintf("%d", record.Memory.MajorPageFaults)},
		{"Virtual peak", models.FormatBytes(record.Memory.PeakVirtualBytes)},
		{"Resident peak", models.FormatBytes(record.Memory.PeakResidentBytes)},
		{"Anonymous", models.FormatBytes(record.Memory.AnonymousBytes)},
		{"File-backed", models.FormatBytes(record.Memory.FileBackedBytes)},
		{"Shared memory", models.FormatBytes(record.Memory.ShmemBytes)},
		{"Page tables", models.FormatBytes(record.Memory.PageTableBytes)},
		{"Disk read total", models.FormatBytes(record.Disk.ReadBytes)},
		{"Disk write total", models.FormatBytes(record.Disk.WriteBytes)},
		{"Logical read", models.FormatBytes(record.Disk.LogicalReadBytes)},
		{"Logical write", models.FormatBytes(record.Disk.LogicalWriteBytes)},
		{"Read syscalls", fmt.Sprintf("%d", record.Disk.ReadSyscalls)},
		{"Write syscalls", fmt.Sprintf("%d", record.Disk.WriteSyscalls)},
		{"Nice / priority", fmt.Sprintf("%d / %d", record.Nice, record.Priority)},
		{"Scheduler policy", schedulerPolicy(record.Policy)},
		{"Processor", fmt.Sprintf("%d", record.Processor)},
	}
	w.performanceCounters.SetRows(rows)
}

func (w *Window) fillMemory() {
	details := w.latest.Memory
	rows := make([][]string, 0, len(details.Mappings))
	for _, mapping := range details.Mappings {
		rows = append(rows, []string{
			models.FormatAddress(mapping.StartAddress),
			models.FormatAddress(mapping.EndAddress),
			mapping.Permissions,
			models.FormatBytes(mapping.SizeBytes),
			models.FormatBytes(mapping.ResidentBytes),
			models.FormatBytes(mapping.PSSBytes),
			models.FormatBytes(mapping.SwapBytes),
			models.SanitizeDisplay(mapping.Path),
		})
	}
	w.memoryMappings.SetRows(rows)
	w.memoryChart.SetValueText("RSS " + models.FormatMebibytes(details.Composition.ResidentBytes))
	w.memoryChart.SetData(histogramLabels(details.Histogram), histogramValues(details.Histogram))
}

func (w *Window) fillThreads() {
	rows := make([][]string, 0, len(w.latest.Threads))
	for _, thread := range w.latest.Threads {
		rows = append(rows, []string{
			fmt.Sprintf("%d", thread.TID),
			models.SanitizeDisplay(thread.Name),
			thread.State,
			models.FormatPercent(thread.CPU.Percent),
			models.FormatDurationShort(thread.CPU.Total),
			fmt.Sprintf("%d", thread.Nice),
			fmt.Sprintf("%d", thread.Priority),
			schedulerPolicy(thread.Policy),
			fmt.Sprintf("%d", thread.Processor),
			models.SanitizeDisplay(thread.WaitChannel),
		})
	}
	w.threads.SetRows(rows)
}

func (w *Window) fillFiles() {
	files := make([]models.OpenFile, 0, len(w.latest.Files.Current)+len(w.latest.Files.Previous))
	files = append(files, w.latest.Files.Current...)
	files = append(files, w.latest.Files.Previous...)
	rows := make([][]string, 0, len(files))
	for _, file := range files {
		status := "open"
		if file.Closed {
			status = "closed"
		}
		if file.Deleted {
			status += " (deleted)"
		}
		rows = append(rows, []string{
			fmt.Sprintf("%d", file.FileDescriptor),
			status,
			string(file.Kind),
			models.SanitizeDisplay(file.Target),
			file.AccessMode,
			fmt.Sprintf("%d", file.Position),
			formatFileSize(file.Size),
			formatTime(file.FirstSeen),
			formatTime(file.LastSeen),
		})
	}
	w.files.SetRows(rows)
}

func (w *Window) fillLibraries() {
	moduleRows := make([][]string, 0, len(w.latest.Libraries.Modules))
	for _, module := range w.latest.Libraries.Modules {
		moduleRows = append(moduleRows, []string{
			models.SanitizeDisplay(module.Name),
			models.FormatBytes(module.SizeBytes),
			module.ELFType,
			module.BuildID,
			module.SONAME,
			models.SanitizeDisplay(module.Path),
			models.SanitizeDisplay(module.ParseError),
		})
	}
	w.modules.SetRows(moduleRows)
	dependencyRows := make([][]string, 0, len(w.latest.Libraries.Edges))
	for _, edge := range w.latest.Libraries.Edges {
		dependencyRows = append(dependencyRows, []string{
			models.SanitizeDisplay(filepath.Base(edge.From)),
			models.SanitizeDisplay(filepath.Base(edge.To)),
			string(edge.Kind),
			formatBool(edge.Resolved),
			models.SanitizeDisplay(edge.Reason),
		})
	}
	w.dependencies.SetRows(dependencyRows)
}

func (w *Window) fillEnvironment() {
	variables := w.latest.Environment.Variables
	reveal := w.revealSecrets.GetActive()
	high, warning := 0, 0
	rows := make([][]string, 0, len(variables))
	for _, variable := range variables {
		value := variable.Value
		if variable.Masked && !reveal {
			value = "••••••••••••"
		}
		severity := ""
		reasons := make([]string, 0, len(variable.Findings))
		for _, finding := range variable.Findings {
			reasons = append(reasons, finding.Reason)
			switch finding.Severity {
			case models.EnvironmentHigh:
				high++
				severity = "HIGH"
			case models.EnvironmentWarning:
				warning++
				if severity == "" {
					severity = "warning"
				}
			default:
				if severity == "" {
					severity = "info"
				}
			}
		}
		if variable.Added {
			reasons = append(reasons, "not present in the parent environment")
		}
		if variable.Changed {
			reasons = append(reasons, "value differs from the parent environment")
		}
		rows = append(rows, []string{
			models.SanitizeDisplay(variable.Name),
			models.SanitizeDisplay(value),
			severity,
			models.SanitizeDisplay(strings.Join(reasons, "; ")),
		})
	}
	w.environment.SetRows(rows)
	if !w.latest.Environment.Available {
		w.environmentBanner.SetText("Environment unavailable: " + w.latest.Environment.Reason)
	} else if high > 0 || warning > 0 {
		w.environmentBanner.SetText(fmt.Sprintf("%d high-risk and %d warning-level environment variables found", high, warning))
	} else {
		w.environmentBanner.SetText("No suspicious environment variables found")
	}
}

func (w *Window) fillSockets() {
	rows := make([][]string, 0, len(w.latest.Sockets))
	for _, socket := range w.latest.Sockets {
		rows = append(rows, []string{
			socket.Protocol,
			socket.State,
			models.SanitizeDisplay(socket.LocalAddress),
			models.SanitizeDisplay(socket.RemoteAddress),
			fmt.Sprintf("%d", socket.Inode),
			fmt.Sprintf("%d", socket.ReceiveQueue),
			fmt.Sprintf("%d", socket.SendQueue),
			models.FormatBytesPerSecond(socket.ReceiveBytesPerSecond),
			models.FormatBytesPerSecond(socket.SendBytesPerSecond),
		})
	}
	w.sockets.SetRows(rows)
}

func (w *Window) fillSecurity() {
	security := w.latest.Security
	namespaces := make([]string, 0, len(security.Namespaces))
	for name, value := range security.Namespaces {
		namespaces = append(namespaces, name+"="+value)
	}
	rows := [][]string{
		{"Real / effective UID", fmt.Sprintf("%d / %d", security.RealUserID, security.EffectiveUserID)},
		{"Saved / filesystem UID", fmt.Sprintf("%d / %d", security.SavedUserID, security.FilesystemUserID)},
		{"Real / effective GID", fmt.Sprintf("%d / %d", security.RealGroupID, security.EffectiveGroupID)},
		{"Supplementary groups", security.SupplementaryGroups},
		{"Capabilities", strings.Join(security.CapabilityNames, " ")},
		{"Capability masks", fmt.Sprintf("eff=%x prm=%x inh=%x bnd=%x amb=%x", security.CapabilityEffective, security.CapabilityPermitted, security.CapabilityInheritable, security.CapabilityBounding, security.CapabilityAmbient)},
		{"Seccomp", fmt.Sprintf("%s (%d filters)", security.SeccompMode, security.SeccompFilters)},
		{"No new privileges", formatBool(security.NoNewPrivileges)},
		{"Tracer PID", fmt.Sprintf("%d", security.TracerPID)},
		{"LSM label", security.LSMLabel},
		{"Login UID", fmt.Sprintf("%d", security.LoginUID)},
		{"OOM score / adjust", fmt.Sprintf("%d / %d", security.OOMScore, security.OOMScoreAdjust)},
		{"Cgroup", security.CgroupPath},
		{"Systemd unit", security.SystemdUnit},
		{"Namespaces", strings.Join(namespaces, " · ")},
		{"CPU affinity", security.CPUsAllowed},
		{"Memory nodes", security.MemsAllowed},
		{"Container", formatBool(security.Container)},
		{"Limits", models.SanitizeDisplay(security.Limits)},
	}
	w.security.SetRows(rows)
}

func histogramLabels(buckets []models.MemoryHistogramBucket) []string {
	labels := make([]string, 0, len(buckets))
	for _, bucket := range buckets {
		labels = append(labels, bucket.Label)
	}
	return labels
}

func histogramValues(buckets []models.MemoryHistogramBucket) []float64 {
	values := make([]float64, 0, len(buckets))
	for _, bucket := range buckets {
		values = append(values, float64(bucket.TotalBytes))
	}
	return values
}

func autoMaximum(values []float64, minimum float64) float64 {
	maximum := minimum
	for _, value := range values {
		if value > maximum {
			maximum = value
		}
	}
	if maximum <= 0 {
		return 1
	}
	return maximum * 1.1
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.Format("2006-01-02 15:04:05")
}

func formatUptime(startedAt time.Time) string {
	if startedAt.IsZero() {
		return ""
	}
	return models.FormatDuration(time.Since(startedAt))
}

func formatBool(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func formatOptionalCount(value int, available bool) string {
	if !available {
		return "restricted"
	}
	return fmt.Sprintf("%d", value)
}

func formatFileSize(value int64) string {
	if value <= 0 {
		return ""
	}
	return models.FormatBytes(uint64(value))
}

func formatNetwork(network models.NetworkUsage) string {
	if !network.Available && network.Reason != "" {
		return "restricted · " + network.Reason
	}
	return fmt.Sprintf("RX %s/s · TX %s/s", models.FormatBytes(uint64(network.ReceivePerSecond)), models.FormatBytes(uint64(network.SendPerSecond)))
}

func schedulerPolicy(policy uint32) string {
	switch policy {
	case 0:
		return "other"
	case 1:
		return "fifo"
	case 2:
		return "rr"
	case 3:
		return "batch"
	case 5:
		return "idle"
	case 6:
		return "deadline"
	default:
		return fmt.Sprintf("%d", policy)
	}
}
