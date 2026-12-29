use strict;
use warnings;
use IO::Handle;
use JSON::PP qw(decode_json);
use PVE::Cluster;
use PVE::QemuConfig;
use PVE::QemuServer;
use PVE::LXC::Config;
use PVE::LXC;

my ($kind, $vmid) = ($ARGV[0] // '') =~ m!\A(qemu|lxc)/([1-9][0-9]{2,8})\z!;
die "Invalid guest\n" unless $vmid;
my $class = $kind eq 'qemu' ? 'PVE::QemuConfig' : 'PVE::LXC::Config';
PVE::Cluster::check_cfs_quorum();
my $restore = ($ARGV[1] // '') eq 'restore';
$class->create_and_lock_config($vmid, 0) if $restore;
$class->lock_config($vmid, sub {
    my $config = $class->load_config($vmid);
    die "Missing create lock\n" if $restore && !$class->has_lock($config, 'create');
    my $running = $kind eq 'qemu' ? PVE::QemuServer::check_running($vmid) : PVE::LXC::check_running($vmid);
    my $online = $kind eq 'qemu' && ($ARGV[1] // '') eq 'online';
    die "Guest locked or unexpected runtime state\n" if (!$restore && $config->{lock})
        || (!!$running != !!$online);
    STDOUT->autoflush(1);
    print "locked\n";
    my $line = <STDIN>;
    return unless $restore && defined($line);
    my $options = decode_json($line);
    die "Invalid isolated configuration\n" if $options->{onboot} || grep { /^(?:net[0-9]+|lock|args|hookscript|lxc\.)/ } keys %$options;
    $class->write_config($vmid, {%$options, lock => 'create'});
    my $installed = $class->load_config($vmid);
    for my $key (keys %$options) {
        die "Unverified restored option: $key\n" unless defined($installed->{$key}) && $installed->{$key} eq $options->{$key};
    }
    die "Missing restore create lock\n" unless $class->has_lock($installed, 'create');
    delete $installed->{lock};
    $class->write_config($vmid, $installed);
    print "configured\n";
});
