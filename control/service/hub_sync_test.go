package service

import (
	"testing"
	"time"
)

// 自动下载的节奏只看"距离上次自动下载过了多久"：间隔从一天改成一分钟后，下一轮检查就该立刻下载，
// 而不是先把旧的一天睡完；手动同步不挪动这个节奏。
func TestHubCheckAutoDueFollowsTheCurrentInterval(t *testing.T) {
	var h hubCheckState
	if !h.autoDue(24 * time.Hour) {
		t.Fatal("first automatic download is due immediately")
	}
	if h.autoDue(24 * time.Hour) {
		t.Fatal("a second download inside the interval must wait")
	}
	h.autoAt = time.Now().Add(-2 * time.Minute) // 上次是 2 分钟前
	if h.autoDue(24 * time.Hour) {
		t.Fatal("still inside the one-day interval")
	}
	if !h.autoDue(time.Minute) {
		t.Fatal("after the interval is shortened to a minute the download is due right away")
	}
	h.record(nil, "") // 手动同步 / 下载记录不影响自动节奏
	if h.autoDue(time.Minute) {
		t.Fatal("recording a check must not restart the interval")
	}
}
