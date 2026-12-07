# Molecule test image (.github/workflows/molecule.yml): Alpine with Python for Ansible and OpenRC as PID 1, so the roles
# can start and enable services the way they do on a real host. The stock image has neither and exits at once.
FROM alpine:3.21
RUN apk add --no-cache openrc python3 sudo \
 && sed -i 's/^\(tty[0-9]*::\)/#\1/' /etc/inittab \
 && sed -i -e 's/^#\?rc_sys=.*/rc_sys="docker"/' \
           -e 's/^#\?rc_env_allow=.*/rc_env_allow="*"/' \
           -e 's/^#\?rc_crashed_stop=.*/rc_crashed_stop=NO/' \
           -e 's/^#\?rc_crashed_start=.*/rc_crashed_start=YES/' \
           -e 's/^#\?rc_provide=.*/rc_provide="loopback net"/' /etc/rc.conf \
 && rm -f /etc/init.d/hwdrivers /etc/init.d/hwclock /etc/init.d/modules /etc/init.d/modules-load /etc/init.d/modloop \
 && sed -i 's/cgroup_add_service /# cgroup_add_service /g' /usr/libexec/rc/sh/openrc-run.sh
CMD ["/sbin/init"]
