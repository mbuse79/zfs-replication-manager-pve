#!/usr/bin/perl
# Native PVE VMID reservation and config lock. New-dataset restore only; no cleanup.
use strict;
use warnings;
use POSIX qw(geteuid);
use JSON::PP qw(decode_json encode_json);
use Digest::SHA qw(sha256_hex);
use PVE::Cluster;
use PVE::INotify;
use PVE::Storage;
use PVE::LXC;
use PVE::LXC::Config;
use PVE::Tools;

die "Native restore requires root\n" unless geteuid()==0;
my $action=shift @ARGV // '';
die "Invalid native restore action\n" unless $action eq 'inspect' || $action eq 'apply';
die "Unexpected arguments\n" if @ARGV;
local %ENV=(PATH=>'/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL=>'C');
my $raw='';while (read(STDIN,my $chunk,8192)) {$raw.=$chunk;die "Request too large\n" if length($raw)>65000;}
my $p=decode_json($raw);die "Object required\n" unless ref($p) eq 'HASH';
my $request=$action eq 'apply' ? $p->{request}:$p;
my ($vmid)=($request->{vmid}//'')=~/\A([1-9][0-9]{2,8})\z/;die "Invalid new VMID\n" unless defined($vmid);
my ($storage)=($request->{storage}//'')=~/\A([A-Za-z][A-Za-z0-9_.-]{0,63})\z/;die "Invalid storage\n" unless defined($storage);
my $node=PVE::INotify::nodename();die "RC6 preview: restore apply disabled\n" if $action eq 'apply';
PVE::Cluster::cfs_update();
PVE::Cluster::check_cfs_quorum();
sub output {
    my ($argv)=@_;my $out='';
    PVE::Tools::run_command($argv,timeout=>30,outfunc=>sub{$out.=$_[0]."\n";die "Read limit\n" if length($out)>2000000;});
    $out =~ s/\s+\z//;return $out;
}
sub property {my($name,$prop)=@_;return output(['/usr/sbin/zfs','get','-H','-p','-o','value',$prop,$name]);}
sub dataset {
    my($name)=@_;die "Invalid dataset\n" unless defined($name) && $name=~m!\A[A-Za-z0-9_.:~-]+(?:/[A-Za-z0-9_.:~-]+)*\z! && $name!~m!(?:^|/)\.{1,2}(?:/|$)!;return $name;
}
sub inspect {
    PVE::Cluster::check_vmid_unused($vmid);
    my $cfg=PVE::Storage::config();my $scfg=PVE::Storage::storage_check_enabled($cfg,$storage,$node);
    die "Local zfspool rootdir storage required\n" unless $scfg->{type} eq 'zfspool' && $scfg->{content}->{rootdir} && !$scfg->{shared};
    my $pool=dataset($scfg->{pool});my ($root)=split('/',$pool);
    die "Destination pool not ONLINE\n" unless output(['/usr/sbin/zpool','list','-H','-o','health',$root]) eq 'ONLINE';
    die "Encrypted destination unsupported\n" unless property($pool,'encryption') eq 'off';
    die "Managed replication tag inherited at destination\n" unless property($pool,'bashclub:zsync') eq '-';
    my $target=$pool.'/subvol-'.$vmid.'-disk-0';
    my $names=output(['/usr/sbin/zfs','list','-H','-r','-o','name',$pool]);
    die "Destination dataset exists\n" if grep {$_ eq $target || index($_,$target.'/')==0} split('\n',$names);
    my $mount=PVE::Storage::path($cfg,$storage.':subvol-'.$vmid.'-disk-0');
    die "Invalid native mount path\n" unless $mount=~m!\A/[A-Za-z0-9_./:~-]+\z! && $mount!~m!(?:^|/)\.{1,2}(?:/|$)!;
    die "Destination path exists\n" if -e $mount || -l $mount;
    my $prefix='';for my $part (grep {length($_)} split('/',$mount)) {$prefix.='/'.$part;die "Symlink mount path\n" if -l $prefix;}
    my $avail=property($pool,'available');my $free=output(['/usr/sbin/zpool','list','-H','-p','-o','free',$root]);
    die "Capacity unavailable\n" unless $avail=~/\A\d+\z/ && $free=~/\A\d+\z/;
    my $storage_raw=JSON::PP->new->canonical->encode($cfg);
    return {storage=>$storage,pool=>$pool,dataset=>$target,mountpoint=>$mount,pool_guid=>property($root,'guid'),available=>0+($avail<$free?$avail:$free),storage_sha=>sha256_hex($storage_raw)};
}
my $dest=inspect();
if ($action eq 'inspect') {print encode_json($dest);exit 0;}
my $old=$p->{destination};die "Destination plan missing\n" unless ref($old) eq 'HASH';
for my $key (qw(storage pool dataset mountpoint pool_guid storage_sha)) {die "Stale destination plan: $key\n" unless defined($old->{$key}) && $old->{$key} eq $dest->{$key};}
my ($rid)=($p->{id}//'')=~/\A(restore-[a-f0-9]{16})\z/;die "Invalid restore ID\n" unless $rid;
my ($jid)=($p->{job}//'')=~/\A(zrm-[a-f0-9]{12})\z/;die "Invalid job\n" unless $jid;
my $source=dataset($p->{replica});my $parent=dataset($p->{parent});
die "Source scope invalid\n" unless index($source,$parent.'/')==0;
my ($snapshot)=($p->{snapshot}//'')=~/\A([a-zA-Z0-9-]+)\z/;die "Invalid snapshot\n" unless $snapshot && index($snapshot,($jid=~s/-//gr).'-')==0;
my $snap=$source.'@'.$snapshot;my ($source_pool)=split('/',$source);my ($dest_pool)=split('/',$dest->{pool});
die "Replica and destination must use separate pools\n" if $source_pool eq $dest_pool;
my ($size)=($p->{size_bytes}//'')=~/\A([0-9]{10,13})\z/;die "Invalid disk quota\n" unless $size && $size>=1073741824 && $size<=1099511627776;
die "Insufficient destination capacity\n" unless $dest->{available}>=$size+67108864;
sub verify_replica {
    for my $check ([$source,'guid',$p->{replica_guid}],[$source_pool,'guid',$p->{replica_pool_guid}],[$parent,'org.bumavory:zrm-owner',$jid],[$snap,'guid',$p->{snapshot_guid}],[$source,'receive_resume_token','-'],[$source,'encryption','off'],[$source,'mounted','no']) {
        die "Replica identity/state changed: $check->[1]\n" unless defined($check->[2]) && property($check->[0],$check->[1]) eq $check->[2];
    }
    die "Replica pool not ONLINE\n" unless output(['/usr/sbin/zpool','list','-H','-o','health',$source_pool]) eq 'ONLINE';
}
verify_replica();
my $referenced=property($snap,'referenced');die "Snapshot exceeds disk quota\n" unless $referenced=~/\A\d+\z/ && $referenced<=$size;
my $text=$p->{restored_config};die "Restore config missing\n" unless defined($text) && length($text)<16000;
my $conf=PVE::LXC::Config::parse_pct_config('/lxc/'.$vmid.'.conf',$text,1);
my %allowed=map {$_=>1} qw(digest snapshots pending arch cores memory swap ostype unprivileged features cpuunits cpulimit cmode console tty hostname onboot rootfs);
for my $key (keys %$conf) {die "Unsafe restored config key: $key\n" unless $allowed{$key};}
die "Unsafe restored guest config\n" unless $conf->{arch} eq 'amd64' && $conf->{unprivileged}==1 && !$conf->{onboot} && $conf->{hostname} eq 'zrm-restore-'.$vmid;
my $mp=PVE::LXC::Config->parse_volume('rootfs',$conf->{rootfs});
die "Restored rootfs identity/size mismatch\n" unless $mp->{volume} eq $storage.':subvol-'.$vmid.'-disk-0' && $mp->{size}==$size;
# Same native VMID reservation used by pct create/clone, including cluster checks.
PVE::LXC::Config->create_and_lock_config($vmid,0);
my $ok=eval { PVE::LXC::Config->lock_config($vmid,sub {
    my $reserved=PVE::LXC::Config->load_config($vmid);
    die "Lost native create lock\n" unless PVE::LXC::Config->has_lock($reserved,'create');
    die "Unexpected new CT running\n" if PVE::LXC::check_running($vmid);
    $conf->{lock}='create';$conf->{description}='ZFS RM '.$rid.'; isolated restore, guest boot/content not verified';
    PVE::LXC::Config->write_config($vmid,$conf);
    verify_replica();
    my $current_names=output(['/usr/sbin/zfs','list','-H','-r','-o','name',$dest->{pool}]);
    die "Destination appeared after reservation\n" if grep {$_ eq $dest->{dataset} || index($_,$dest->{dataset}.'/')==0} split('\n',$current_names);
    die "Destination path appeared\n" if -e $dest->{mountpoint} || -l $dest->{mountpoint};
    # Full single-snapshot restore, without property export, recursive send, -F or rename.
    my $target=$dest->{dataset};
    my @send=('/usr/sbin/zfs','send',$snap);
    my @receive=('/usr/sbin/zfs','receive','-u','-o','mountpoint='.$dest->{mountpoint},'-o','canmount=on','-o','readonly=off',
        '-o','acltype=posixacl','-o','xattr=sa','-o','refquota='.$size,'-o','org.bumavory:restore='.$rid,$target);
    local $SIG{TERM}=sub {die "Restore interrupted; new CT remains locked\n"};
    PVE::Tools::run_command([\@send,\@receive],timeout=>1500);
    die "Restored snapshot GUID differs\n" unless property($target.'@'.$snapshot,'guid') eq $p->{snapshot_guid};
    die "Restore ownership differs\n" unless property($target,'org.bumavory:restore') eq $rid;
    die "Restore quota differs\n" unless property($target,'refquota') eq $size;
    die "Receive resume token found\n" unless property($target,'receive_resume_token') eq '-';
    die "Unexpected replication tag\n" unless property($target,'bashclub:zsync') eq '-';
    verify_replica();
    # Mount via native storage activation, so a later explicit pct start sees the rootfs.
    my $activation_cfg=PVE::Storage::config();
    die "Storage configuration changed during restore\n" unless sha256_hex(JSON::PP->new->canonical->encode($activation_cfg)) eq $dest->{storage_sha};
    PVE::Storage::activate_volumes($activation_cfg,[$mp->{volume}]);
    die "Restored mount path differs\n" unless property($target,'mountpoint') eq $dest->{mountpoint};
    die "Restored filesystem not mounted\n" unless property($target,'mounted') eq 'yes';
    die "Unexpected new CT running\n" if PVE::LXC::check_running($vmid);
    delete $conf->{lock};PVE::LXC::Config->write_config($vmid,$conf);
    my $verify=PVE::LXC::Config->load_config($vmid);
    die "Unsafe post-restore config\n" if $verify->{lock} || $verify->{onboot} || grep {/^net\d+$/} keys %$verify;
    die "Post-restore rootfs differs\n" unless $verify->{rootfs} eq $conf->{rootfs};
    my $dataset_guid=property($target,'guid');die "New dataset GUID unverified\n" unless $dataset_guid=~/\A[0-9]+\z/ && $dataset_guid ne $p->{replica_guid};
    print encode_json({vmid=>0+$vmid,dataset=>$target,dataset_guid=>$dataset_guid,snapshot_guid=>$p->{snapshot_guid},stopped=>JSON::PP::true,network_isolated=>JSON::PP::true});
}); 1; };
if (!$ok) {
    my $error=$@ || "Restore failed\n";
    eval {PVE::LXC::Config->lock_config($vmid,sub {
        my $current=PVE::LXC::Config->load_config($vmid);
        if (($current->{description}//'') eq 'ZFS RM '.$rid.'; isolated restore, guest boot/content not verified' || PVE::LXC::Config->has_lock($current,'create')) {
            $current->{lock}='create';PVE::LXC::Config->write_config($vmid,$current);
        }
    });};
    die $error;
}
