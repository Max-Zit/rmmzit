#!/bin/sh
# Runs inside the newly installed system (preseed late_command).
set -e
cd /root/rmmzit-install
# The appliance marker first: the package then installs the setup menu and
# the start-up script of the appliance.
mkdir -p /var/lib/rmmzit
touch /var/lib/rmmzit/.appliance
dpkg -i rmmzit-server_*.deb
# The package enables the console, but its database gets a password only at
# the first start: rmmzit-firstboot enables and starts it after that.
systemctl disable rmmzit-server.service
install -m 0755 rmmzit-firstboot /usr/local/sbin/rmmzit-firstboot
install -m 0644 rmmzit-firstboot.service /etc/systemd/system/rmmzit-firstboot.service
systemctl enable rmmzit-firstboot.service
# Automatic security updates of Debian.
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' > /etc/apt/apt.conf.d/20auto-upgrades
# Where to get the source code of the GPL software, and the exact Debian
# packages of this installation.
mkdir -p /usr/share/doc/rmmzit
install -m 0644 SOURCE-CODE.txt /usr/share/doc/rmmzit/SOURCE-CODE.txt
dpkg-query -W -f '${Package} ${Version}\n' > /usr/share/doc/rmmzit/debian-packages.txt
# The administrator chooses its own password at the first sign-in.
chage -d 0 rzadmin
usermod -aG sudo rzadmin
# systemd-networkd with DHCP on whatever adapter the machine has, and DNS
# from the lease (systemd-resolved): the same on a server and in every copy
# of a VM image. Settings → Network changes it later.
mkdir -p /etc/systemd/network
printf '# Written by RMMZit (Settings -> Network).\n[Match]\nName=en* eth*\n\n[Network]\nDHCP=ipv4\n' > /etc/systemd/network/50-rmmzit.network
printf 'auto lo\niface lo inet loopback\n' > /etc/network/interfaces
systemctl enable systemd-networkd systemd-networkd-wait-online systemd-resolved
ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
# No name announcements on the network (LLMNR, mDNS): only ports 22, 8443 and
# 8444 stay open.
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > /etc/systemd/resolved.conf.d/50-rmmzit.conf
if [ -f IMAGE ]; then
    # A VM image is copied many times: no host identity baked in (SSH keys
    # and the machine ID are created at the first start).
    rm -f /etc/ssh/ssh_host_*
    truncate -s 0 /etc/machine-id
    rm -f /var/lib/dbus/machine-id
    rm -f /root/.rmmzit-*-first-password
    apt-get clean
fi
