// Package mainwindow builds the process list, system summary, and details
// window coordination.
package mainwindow

import (
	"fmt"
	"strings"
	"time"

	"github.com/cookiengineer/procexp/bindings/gtk4"
	"github.com/cookiengineer/procexp/models"
	"github.com/cookiengineer/procexp/services/source"
	"github.com/cookiengineer/procexp/ui/processdetails"
)

type Window struct {
	application *gtk4.Application
	window      *gtk4.Window
	monitor     source.SnapshotSource
	details     source.DetailSource
	actions     source.ActionSource
	target      string

	table           *gtk4.Table
	title           *gtk4.Label
	search          *gtk4.Entry
	status          *gtk4.Label
	pauseButton     *gtk4.Button
	titleShown      bool
	searchShown     bool
	titleThreshold  int
	searchThreshold int
	cpuGraph        *gtk4.HistoryGraph
	memoryGraph     *gtk4.HistoryGraph
	diskGraph       *gtk4.HistoryGraph
	networkGraph    *gtk4.HistoryGraph

	columns           []models.Column
	columnIndex       map[string]int
	sortColumn        string
	sortAscending     bool
	treeMode          bool
	showKernelThreads bool
	treeDepth         map[models.ProcessIdentity]int

	displayed  []models.ProcessRecord
	filterText string
	paused     bool

	updateTimer    uint
	detailsWindows map[models.ProcessIdentity]*processdetails.Window
}

func New(application *gtk4.Application, sampler source.SnapshotSource, detailService source.DetailSource, actionService source.ActionSource, target string) *Window {
	window := &Window{
		application:    application,
		monitor:        sampler,
		details:        detailService,
		actions:        actionService,
		target:         target,
		columns:        models.DefaultColumns(),
		columnIndex:    make(map[string]int),
		sortColumn:     "cpu",
		sortAscending:  false,
		detailsWindows: make(map[models.ProcessIdentity]*processdetails.Window),
	}
	window.build()
	window.updateTimer = gtk4.TimeoutAdd(1000, window.refresh)
	return window
}

func (w *Window) build() {
	w.window = gtk4.ApplicationWindowNew(w.application)
	windowTitle := "Process Explorer"
	titleText := "Process Explorer"
	if w.target != "" {
		windowTitle = "Process Explorer — " + w.target
		titleText = "Process Explorer — " + w.target
	}
	w.window.SetTitle(windowTitle)
	w.window.SetDefaultSize(1480, 900)

	header := gtk4.HeaderBarNew()
	w.title = gtk4.LabelNew(titleText)
	header.SetTitleWidget(&w.title.Widget)

	w.pauseButton = gtk4.ButtonNewWithLabel("Pause")
	w.pauseButton.OnClicked(w.togglePause)
	header.PackStart(&w.pauseButton.Widget)

	refreshButton := gtk4.ButtonNewWithLabel("Refresh")
	refreshButton.OnClicked(func() {
		w.monitor.SampleOnce()
		w.refresh()
	})
	header.PackStart(&refreshButton.Widget)

	treeToggle := gtk4.CheckButtonNewWithLabel("Tree")
	treeToggle.OnToggled(func() {
		w.treeMode = treeToggle.GetActive()
		w.refreshView()
	})
	header.PackStart(&treeToggle.Widget)

	kernelToggle := gtk4.CheckButtonNewWithLabel("Kernel")
	kernelToggle.SetTooltip("Show kernel threads such as kworker and ksoftirqd")
	kernelToggle.OnToggled(func() {
		w.showKernelThreads = kernelToggle.GetActive()
		w.refreshView()
	})
	header.PackStart(&kernelToggle.Widget)

	detailsButton := gtk4.ButtonNewWithLabel("Details")
	detailsButton.OnClicked(func() {
		row := w.table.SelectedRow()
		if row >= 0 && row < len(w.displayed) {
			w.openDetails(w.displayed[row])
		}
	})
	header.PackStart(&detailsButton.Widget)

	w.search = gtk4.EntryNew()
	w.search.SetPlaceholder("Filter by name, command, user, or PID")
	w.search.SetSizeRequest(280, -1)
	w.search.OnChanged(func() {
		w.filterText = w.search.GetText()
		w.refreshView()
	})
	header.PackEnd(&w.search.Widget)
	w.titleThreshold = header.MeasureWidth()
	w.title.Hide()
	w.searchThreshold = header.MeasureWidth()
	w.search.Hide()
	w.window.SetTitlebar(header)
	w.window.OnLayout(w.updateHeaderVisibility)

	content := gtk4.BoxNew(gtk4.OrientationVertical, 0)

	summary := gtk4.BoxNew(gtk4.OrientationHorizontal, 12)
	summary.SetMarginStart(8)
	summary.SetMarginEnd(8)
	summary.SetMarginTop(6)
	summary.SetMarginBottom(6)
	summary.SetHomogeneous(true)
	w.cpuGraph = gtk4.HistoryGraphNew()
	w.cpuGraph.SetTitle("CPU")
	w.cpuGraph.SetHExpand(true)
	w.cpuGraph.SetSizeRequest(200, 84)
	summary.Append(&w.cpuGraph.Widget)

	w.memoryGraph = gtk4.HistoryGraphNew()
	w.memoryGraph.SetTitle("Memory")
	w.memoryGraph.SetHExpand(true)
	w.memoryGraph.SetSizeRequest(200, 84)
	summary.Append(&w.memoryGraph.Widget)

	w.diskGraph = gtk4.HistoryGraphNew()
	w.diskGraph.SetTitle("Disk I/O")
	w.diskGraph.SetHExpand(true)
	w.diskGraph.SetSizeRequest(200, 84)
	summary.Append(&w.diskGraph.Widget)

	w.networkGraph = gtk4.HistoryGraphNew()
	w.networkGraph.SetTitle("Network")
	w.networkGraph.SetHExpand(true)
	w.networkGraph.SetSizeRequest(200, 84)
	summary.Append(&w.networkGraph.Widget)
	content.Append(&summary.Widget)

	w.table = gtk4.TableNew()
	w.table.SetHExpand(true)
	w.table.SetVExpand(true)
	w.configureTableColumns()
	w.table.OnColumnClicked(w.onColumnClicked)
	w.table.OnRowActivated(w.onRowActivated)
	content.Append(&w.table.Widget)

	w.status = gtk4.LabelNew("Waiting for the first sample…")
	w.status.SetXAlign(0)
	w.status.SetMarginStart(10)
	w.status.SetMarginEnd(10)
	w.status.SetMarginTop(4)
	w.status.SetMarginBottom(4)
	content.Append(&w.status.Widget)

	w.window.SetChild(&content.Widget)
	w.window.OnCloseRequest(func() bool {
		if w.updateTimer != 0 {
			gtk4.TimeoutRemove(w.updateTimer)
			w.updateTimer = 0
		}
		return false
	})
}

const headerWidthMargin = 16

func (w *Window) updateHeaderVisibility(width, _ int) {
	if width <= 0 {
		return
	}
	showSearch := width >= w.searchThreshold+headerWidthMargin
	showTitle := showSearch && width >= w.titleThreshold+headerWidthMargin
	if showTitle != w.titleShown {
		if showTitle {
			w.title.Show()
		} else {
			w.title.Hide()
		}
		w.titleShown = showTitle
	}
	if showSearch != w.searchShown {
		if showSearch {
			w.search.Show()
		} else {
			w.search.Hide()
		}
		w.searchShown = showSearch
	}
}

func (w *Window) configureTableColumns() {
	w.columnIndex = make(map[string]int, len(w.columns))
	tableColumns := make([]gtk4.TableColumn, len(w.columns))
	for index, column := range w.columns {
		w.columnIndex[column.ID] = index
		tableColumns[index] = gtk4.TableColumn{Title: column.Title, MinimumWidth: column.DefaultWidth, RightAligned: column.RightAligned}
	}
	w.table.SetColumns(tableColumns)
	w.table.SetSortIndicator(w.columnIndex[w.sortColumn], w.sortAscending)
}

func (w *Window) Present() {
	w.window.Present()
}

func (w *Window) togglePause() {
	w.paused = !w.paused
	if w.paused {
		w.pauseButton.SetLabel("Resume")
	} else {
		w.pauseButton.SetLabel("Pause")
		w.refresh()
	}
}

func (w *Window) onColumnClicked(columnIndex int) {
	if columnIndex < 0 || columnIndex >= len(w.columns) {
		return
	}
	column := w.columns[columnIndex]
	if w.sortColumn == column.ID {
		w.sortAscending = !w.sortAscending
	} else {
		w.sortColumn = column.ID
		w.sortAscending = column.SortKind == models.SortText
	}
	w.table.SetSortIndicator(columnIndex, w.sortAscending)
	w.refreshView()
}

func (w *Window) onRowActivated(row int) {
	if row < 0 || row >= len(w.displayed) {
		return
	}
	w.openDetails(w.displayed[row])
}

func (w *Window) openDetails(record models.ProcessRecord) {
	if existing, ok := w.detailsWindows[record.Identity]; ok {
		existing.Present()
		return
	}
	detailWindow := processdetails.NewWindow(w.window, record, w.monitor, w.details, w.actions, w.target, func(identity models.ProcessIdentity) {
		delete(w.detailsWindows, identity)
	})
	w.detailsWindows[record.Identity] = detailWindow
	detailWindow.Present()
}

func (w *Window) refresh() {
	if w.paused {
		return
	}
	w.refreshView()
	w.refreshSystemGraphs()
	if status, ok := w.monitor.(source.ConnectionStatus); ok {
		if err := status.ConnectionError(); err != nil {
			w.status.SetText("Remote connection lost: " + err.Error())
		} else if received := status.LastReceived(); !received.IsZero() && time.Since(received) > 5*time.Second {
			w.status.SetText(fmt.Sprintf("Remote %s: no snapshot received for %s", w.target, time.Since(received).Round(time.Second)))
		}
	}
}

func (w *Window) refreshView() {
	snapshot := w.monitor.Snapshot()
	if snapshot == nil {
		return
	}
	records := make([]models.ProcessRecord, 0, len(snapshot.Processes))
	filter := strings.ToLower(strings.TrimSpace(w.filterText))
	w.treeDepth = make(map[models.ProcessIdentity]int)
	if w.treeMode {
		depth := make(map[models.ProcessIdentity]int)
		visited := make(map[models.ProcessIdentity]bool)
		var visit func(models.ProcessIdentity, int)
		visit = func(identity models.ProcessIdentity, level int) {
			if visited[identity] {
				return
			}
			visited[identity] = true
			depth[identity] = level
			if record, ok := snapshot.Processes[identity]; ok {
				records = append(records, record)
			}
			for _, child := range snapshot.Children[identity] {
				visit(child, level+1)
			}
		}
		for _, root := range snapshot.Roots {
			visit(root, 0)
		}
		for identity, record := range snapshot.Processes {
			if !visited[identity] {
				depth[identity] = 0
				records = append(records, record)
			}
		}
		w.treeDepth = depth
	} else {
		for _, record := range snapshot.Processes {
			records = append(records, record)
		}
		models.SortProcesses(records, w.sortColumn, w.sortAscending)
	}
	filtered := records[:0]
	hiddenKernelThreads := 0
	for _, record := range records {
		if !w.showKernelThreads && record.Flags.Has(models.FlagKernelThread) {
			hiddenKernelThreads++
			continue
		}
		if filter != "" && !matchesFilter(record, filter) {
			continue
		}
		filtered = append(filtered, record)
	}
	w.displayed = filtered

	rows := make([][]string, 0, len(filtered))
	for _, record := range filtered {
		row := make([]string, len(w.columns))
		for index, column := range w.columns {
			value := column.Value(record)
			if column.ID == "name" && w.treeMode {
				value = strings.Repeat("  ", w.treeDepth[record.Identity]) + value
			}
			row[index] = models.SanitizeDisplay(value)
		}
		rows = append(rows, row)
	}
	w.table.SetRows(rows)

	hiddenSuffix := ""
	if hiddenKernelThreads > 0 {
		hiddenSuffix = fmt.Sprintf(" · %d kernel hidden", hiddenKernelThreads)
	}
	w.status.SetText(fmt.Sprintf(
		"%d shown · %d total · %d threads · CPU %.1f%% · memory %s / %s%s · sampled %s",
		len(filtered),
		snapshot.System.ProcessCount,
		snapshot.System.ThreadCount,
		snapshot.System.CPU.Percent,
		models.FormatBytes(snapshot.System.Memory.UsedBytes),
		models.FormatBytes(snapshot.System.Memory.TotalBytes),
		hiddenSuffix,
		snapshot.SampledAt.Format(time.TimeOnly),
	))
}

func (w *Window) refreshSystemGraphs() {
	history := w.monitor.SystemHistory()
	snapshot := w.monitor.Snapshot()
	if history == nil || snapshot == nil {
		return
	}
	w.cpuGraph.SetValueText(fmt.Sprintf("%.1f %%", snapshot.System.CPU.Percent))
	w.memoryGraph.SetValueText(models.FormatMebibytes(snapshot.System.Memory.UsedBytes))
	w.diskGraph.SetValueText(models.FormatDiskRates(snapshot.System.Disk.ReadBytesPerSecond, snapshot.System.Disk.WriteBytesPerSecond))
	w.networkGraph.SetValueText(models.FormatNetworkRates(snapshot.System.Network.ReceiveBytesPerSecond, snapshot.System.Network.SendBytesPerSecond))
	w.cpuGraph.SetMax(100)
	w.cpuGraph.SetSeries(0, history.CPUPercent.Values())
	memoryValues := history.MemoryUsedBytes.Values()
	w.memoryGraph.SetMax(autoMaximum(memoryValues, 1))
	w.memoryGraph.SetSeries(0, memoryValues)
	readValues := history.ReadBytesPerSecond.Values()
	writeValues := history.WriteBytesPerSecond.Values()
	w.diskGraph.SetMax(autoMaximum(append(append([]float64{}, readValues...), writeValues...), 1))
	w.diskGraph.SetSeries(0, readValues)
	w.diskGraph.SetSeries(1, writeValues)
	receiveValues := history.ReceiveBytesPerSecond.Values()
	sendValues := history.SendBytesPerSecond.Values()
	w.networkGraph.SetMax(autoMaximum(append(append([]float64{}, receiveValues...), sendValues...), 1))
	w.networkGraph.SetSeries(0, receiveValues)
	w.networkGraph.SetSeries(1, sendValues)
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

func matchesFilter(record models.ProcessRecord, filter string) bool {
	if strings.Contains(strings.ToLower(record.Name), filter) ||
		strings.Contains(strings.ToLower(record.CommandLine), filter) ||
		strings.Contains(strings.ToLower(record.UserName), filter) {
		return true
	}
	return strings.Contains(fmt.Sprintf("%d", record.Identity.PID), filter)
}
