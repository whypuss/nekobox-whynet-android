// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !darwin

package macos

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"time"
)

const DefaultUpdateRepo = "whypuss/nekobox-mac"

type SystemInfo struct {
	OSVersion string `json:"osVersion"`
	Arch      string `json:"arch"`
	ChipLabel string `json:"chipLabel"`
	IsRoot    bool   `json:"isRoot"`
	CanTUN    bool   `json:"canTun"`
}

type PermissionStatus struct {
	AppPath          string   `json:"appPath"`
	InApplications   bool     `json:"inApplications"`
	InReadOnlyVolume bool     `json:"inReadOnlyVolume"`
	HasQuarantine    bool     `json:"hasQuarantine"`
	IsSigned         bool     `json:"isSigned"`
	IsDeveloperID    bool     `json:"isDeveloperId"`
	IsRoot           bool     `json:"isRoot"`
	CanTUN           bool     `json:"canTun"`
	OSVersion        string   `json:"osVersion"`
	OSMajor          int      `json:"osMajor"`
	Arch             string   `json:"arch"`
	ChipLabel        string   `json:"chipLabel"`
	NetworkServices  []string `json:"networkServices"`
	NeedsGuide       bool     `json:"needsGuide"`
	BlockingIssues   []string `json:"blockingIssues"`
	Reasons          []string `json:"reasons"`
	QuarantineCmd    string   `json:"quarantineCmd"`
	TunLaunchCmd     string   `json:"tunLaunchCmd"`
}

type SystemProxyStatus struct {
	Enabled  bool     `json:"enabled"`
	Host     string   `json:"host,omitempty"`
	Port     int      `json:"port,omitempty"`
	Services []string `json:"services,omitempty"`
}

type InstalledApp struct {
	Name        string `json:"name"`
	BundleID    string `json:"bundleId"`
	ProcessName string `json:"processName"`
	Path        string `json:"path"`
	IsSystem    bool   `json:"isSystem"`
	Category    string `json:"category"`
}

type UpdateAsset struct {
	Name        string `json:"name"`
	Arch        string `json:"arch"`
	Size        int64  `json:"size"`
	DownloadURL string `json:"downloadUrl"`
}

type UpdateCheckResult struct {
	CurrentVersion   string       `json:"currentVersion"`
	LatestVersion    string       `json:"latestVersion"`
	LatestTag        string       `json:"latestTag"`
	HasUpdate        bool         `json:"hasUpdate"`
	ReleaseName      string       `json:"releaseName"`
	ReleaseNotes     string       `json:"releaseNotes"`
	ReleaseURL       string       `json:"releaseUrl"`
	PublishedAt      string       `json:"publishedAt"`
	Asset            *UpdateAsset `json:"asset,omitempty"`
	SHA256SumsURL    string       `json:"sha256SumsUrl,omitempty"`
	InstallTarget    string       `json:"installTarget"`
	CanInPlaceUpdate bool         `json:"canInPlaceUpdate"`
	CheckedAt        int64        `json:"checkedAt"`
}

type UpdateProgress struct {
	Active          bool   `json:"active"`
	Stage           string `json:"stage"`
	TargetVersion   string `json:"targetVersion,omitempty"`
	AssetName       string `json:"assetName,omitempty"`
	DownloadedBytes int64  `json:"downloadedBytes"`
	TotalBytes      int64  `json:"totalBytes"`
	Percent         int    `json:"percent"`
	Message         string `json:"message,omitempty"`
	Error           string `json:"error,omitempty"`
	InstallTarget   string `json:"installTarget,omitempty"`
}

type ApplyRequest struct {
	Version       string `json:"version"`
	AssetName     string `json:"assetName"`
	DownloadURL   string `json:"downloadUrl"`
	SHA256SumsURL string `json:"sha256SumsUrl"`
}

type Updater struct {
	repo     string
	mu       sync.Mutex
	progress UpdateProgress
}

func NewUpdater(repo string) *Updater {
	if strings.TrimSpace(repo) == "" {
		repo = DefaultUpdateRepo
	}
	return &Updater{repo: repo, progress: UpdateProgress{Stage: "idle"}}
}

func (u *Updater) Status() UpdateProgress {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.progress
}

func (u *Updater) Check(_ context.Context, currentVersion, _ string, _ int) (*UpdateCheckResult, error) {
	return &UpdateCheckResult{
		CurrentVersion:   currentVersion,
		LatestVersion:    currentVersion,
		HasUpdate:        false,
		CanInPlaceUpdate: false,
		CheckedAt:        time.Now().UnixMilli(),
	}, nil
}

func (u *Updater) StartApply(_ ApplyRequest, _, _ string, _ int, _ func()) error {
	return errors.New("Android 版请通过 APK 安装更新")
}

func SetLaunchAtLogin(_ bool, _ string) error    { return nil }
func IsLaunchAtLoginEnabled() bool               { return false }
func CanUseTUN() bool                            { return true }
func OpenURL(_ string) error                     { return nil }
func ClearQuarantine(_ string) bool              { return true }
func InstallToApplications(p string) (string, error) { return p, nil }
func OpenSystemSettings(_ string) error          { return nil }
func ActiveNetworkServices() ([]string, error)   { return []string{}, nil }
func EnableSystemProxy(_ string, _ int) ([]string, error) { return nil, nil }
func DisableSystemProxy() error                  { return nil }
func GetSystemProxyStatus() SystemProxyStatus    { return SystemProxyStatus{} }
func ExtraProcessNamesForBundle(_ string) []string { return nil }
func LookupInstalledAppsByBundleID() map[string]InstalledApp { return map[string]InstalledApp{} }
func ListInstalledApps() []InstalledApp          { return []InstalledApp{} }
func NormalizeVersion(v string) string           { return strings.TrimPrefix(strings.TrimSpace(v), "v") }
func CompareSemver(_, _ string) int              { return 0 }
func IsAllowedUpdateURL(_ string) bool           { return false }
func ResolveInstallTarget(p string) string       { return p }

func GetSystemInfo() SystemInfo {
	label := "Android (" + runtime.GOARCH + ")"
	osVer := "Android"
	if runtime.GOOS != "android" {
		osVer = runtime.GOOS
		label = runtime.GOOS + "/" + runtime.GOARCH
	}
	return SystemInfo{
		OSVersion: osVer,
		Arch:      runtime.GOARCH,
		ChipLabel: label,
		IsRoot:    false,
		CanTUN:    true,
	}
}

func InspectPermissions(appPath, _ string) PermissionStatus {
	si := GetSystemInfo()
	return PermissionStatus{
		AppPath:         appPath,
		InApplications:  true,
		IsSigned:        true,
		IsDeveloperID:   true,
		CanTUN:          true,
		OSVersion:       si.OSVersion,
		Arch:            si.Arch,
		ChipLabel:       si.ChipLabel,
		NetworkServices: []string{},
		NeedsGuide:      false,
	}
}
