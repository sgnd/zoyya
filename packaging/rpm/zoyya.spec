# The rpm of zoyya, built by packaging/build.sh from files built before:
# nothing is compiled here. zoyya_version and zoyya_root come from build.sh.
Name:           zoyya
Version:        %{zoyya_version}
Release:        1
Summary:        Per-program firewall and network monitor
License:        AGPL-3.0-only AND GPL-2.0-only AND CC-BY-4.0
URL:            https://github.com/sgnd/zoyya
Requires:       systemd

# Static Go programs: no debug package, and none of the scripts that would
# strip or change them after the install.
%global debug_package %{nil}
%global __os_install_post %{nil}

%description
zoyya shows which program talks to which host, for people and AI agents,
from the command line. The package installs the command zoyya, the daemon
zoyyad and its systemd unit; `sudo zoyya service install` starts it.

%install
mkdir -p %{buildroot}
cp -a %{zoyya_root}/. %{buildroot}/

%files
%defattr(-,root,root,-)
/usr/bin/zoyya
%dir /usr/libexec/zoyya
/usr/libexec/zoyya/zoyyad
/usr/lib/systemd/system/zoyyad.service
/usr/share/polkit-1/actions/io.github.sgnd.zoyya.confirm.policy
%dir /usr/share/zoyya
/usr/share/zoyya/dbip-country-lite.mmdb
%dir /usr/share/doc/zoyya
%doc /usr/share/doc/zoyya/LINKING-bpf.md
%doc /usr/share/doc/zoyya/ATTRIBUTION-db-ip.md
%license /usr/share/doc/zoyya/LICENSE
%license /usr/share/doc/zoyya/LICENSE-bpf
%license /usr/share/doc/zoyya/LICENSE-db-ip
%license /usr/share/doc/zoyya/THIRD_PARTY_NOTICES

# A first install leaves zoyyad off: the person starts it with
# `sudo zoyya service install`.
%post
if [ -d /run/systemd/system ]; then systemctl daemon-reload || :; fi
if [ "$1" -eq 1 ]; then echo "zoyya is installed. Start it with: sudo zoyya service install"; fi

# On a removal (not an upgrade) zoyyad stops and leaves the boot.
%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
	systemctl disable --now zoyyad.service
fi
# A table of the queue that a crash left goes too, through netlink, so a
# machine without the nft program gets its network back without a reboot.
if [ "$1" -eq 0 ]; then
	/usr/libexec/zoyya/zoyyad remove-queue-table || :
fi

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload || :; fi
# On a removal the pins, which keep the sensor's programs attached, go too.
if [ "$1" -eq 0 ]; then
	rm -rf /sys/fs/bpf/zoyya
fi

# At the end of an upgrade, a zoyyad that runs restarts on the new files.
# This runs from the new package, so a later fix of it applies at once.
# A removal keeps the rules, settings and log; `zoyya service uninstall`
# deletes them.
%posttrans
if [ -d /run/systemd/system ] && systemctl is-active --quiet zoyyad.service; then
	systemctl daemon-reload || :
	systemctl restart zoyyad.service || echo "zoyya: zoyyad did not start again; read why with: zoyya service read" >&2
fi
