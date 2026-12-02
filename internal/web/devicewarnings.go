package web

import (
	"context"
	"net/http"
)

// settingDeviceList holds the options of the device list.
const settingDeviceList = "device_list"

// DeviceListSettings: marks shown in the device list. The zero value is
// the default (every mark on), so a console without the setting keeps
// today's behaviour.
type DeviceListSettings struct {
	// SameHostnameOff hides the "Same hostname" mark (for example where
	// many devices share a hostname by design and are told apart by their
	// display names).
	SameHostnameOff bool `json:"same_hostname_off,omitempty"`
}

func (s *Server) deviceList(ctx context.Context) DeviceListSettings {
	var d DeviceListSettings
	_ = s.store.GetSetting(ctx, settingDeviceList, &d)
	return d
}

func (s *Server) handleDeviceWarningsSave(w http.ResponseWriter, r *http.Request) {
	d := DeviceListSettings{SameHostnameOff: r.FormValue("same_hostname") != "1"}
	if err := s.store.SetSetting(r.Context(), settingDeviceList, d); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.device-list", "settings", "device list: same hostname mark %s", map[bool]string{true: "off", false: "on"}[d.SameHostnameOff])
	s.redirect(w, r, "/settings/monitoring#device-list", "Saved.")
}
