package manager

import (
	"context"
	"strings"
)

type RenewalStatus struct {
	Known        bool   `json:"known"`
	Installed    bool   `json:"installed"`
	Enabled      bool   `json:"enabled"`
	Active       bool   `json:"active"`
	NextCheck    string `json:"next_check"`
	LastCheck    string `json:"last_check"`
	ServiceState string `json:"service_state"`
	LastResult   string `json:"last_result"`
	ExitCode     string `json:"exit_code"`
	Message      string `json:"message"`
}

func systemdProperties(out string) map[string]string {
	p := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			p[k] = strings.TrimSpace(v)
		}
	}
	return p
}

func DetectRenewal(ctx context.Context, r Runner) RenewalStatus {
	out, err := r.Run(ctx, "systemctl", "show", "ngm-renew.timer", "--no-pager", "--property=LoadState,UnitFileState,ActiveState,NextElapseUSecRealtime,LastTriggerUSec")
	if err != nil {
		return RenewalStatus{Message: "无法查询 systemd 续期任务，请检查 systemd 是否可用"}
	}
	p := systemdProperties(out)
	if p["LoadState"] == "" {
		return RenewalStatus{Message: "systemd 未返回续期任务状态"}
	}
	s := RenewalStatus{Known: true, Installed: p["LoadState"] != "not-found"}
	if !s.Installed {
		s.Message = "尚未安装自动续期任务"
		return s
	}
	if p["LoadState"] != "loaded" {
		s.Message = "续期任务加载异常：" + p["LoadState"]
		return s
	}
	s.Enabled = p["UnitFileState"] == "enabled" || p["UnitFileState"] == "enabled-runtime"
	s.Active = p["ActiveState"] == "active"
	s.NextCheck = p["NextElapseUSecRealtime"]
	s.LastCheck = p["LastTriggerUSec"]
	s.Message = "已开启自动续期"
	if !s.Active {
		s.Message = "续期定时器当前未运行"
	} else if !s.Enabled {
		s.Message = "定时器正在运行，但未设置开机自动启动"
	} else if p["UnitFileState"] == "enabled-runtime" {
		s.Message = "仅当前运行期启用，重启后不会自动启动"
	}
	out, err = r.Run(ctx, "systemctl", "show", "ngm-renew.service", "--no-pager", "--property=LoadState,ActiveState,Result,ExecMainStatus,ExecMainStartTimestamp")
	if err != nil {
		s.LastResult = "unknown"
		return s
	}
	service := systemdProperties(out)
	s.ServiceState = service["ActiveState"]
	if service["LoadState"] != "loaded" {
		s.LastResult = "unknown"
		s.Message = "续期服务缺失或加载异常，请重新安装续期任务"
		return s
	}
	if service["ExecMainStartTimestamp"] != "" && service["ExecMainStartTimestamp"] != "n/a" {
		s.LastResult = service["Result"]
		s.ExitCode = service["ExecMainStatus"]
	}
	return s
}
