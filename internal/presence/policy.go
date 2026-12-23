package presence

// PolicyFile is the name of the file of ActionID that polkit reads from its
// actions folder.
const PolicyFile = ActionID + ".policy"

// Policy is the polkit action file of the person check. Every default is
// auth_admin: an admin's password each time, never kept (auth_admin_keep),
// for every session, active or not. No rule ships that grants it without a
// password. The message polkit shows is the daemon's text of the change,
// which replaces the one here.
func Policy() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<!-- The person check of zoyya. zoyyad asks for an admin's password before a
     change only a person may make. Every default is auth_admin and none
     keeps the answer: each change asks again. -->
<policyconfig>
  <vendor>zoyya</vendor>
  <vendor_url>https://github.com/sgnd/zoyya</vendor_url>
  <action id="` + ActionID + `">
    <description>Confirm a zoyya change that only a person may make</description>
    <message>zoyyad asks a person to confirm a change to the firewall</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
  </action>
</policyconfig>
`
}
