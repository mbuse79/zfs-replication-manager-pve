package PVE::API2::ZFSReplicationManager;
# Adapted from ZFSM's node-scoped read-only RESTHandler pattern. AGPL-3.0-only.
use strict;
use warnings;
use base qw(PVE::RESTHandler);
use PVE::JSONSchema qw(get_standard_option);
use JSON::PP qw(decode_json);
use PVE::INotify;

# The literal identifies the module loaded in the running daemon, independently
# of a package already written to disk.
__PACKAGE__->register_method({
    name => 'activation', path => 'activation', method => 'GET', protected => 1, proxyto => 'node',
    description => 'Identify the ZFS RM module loaded by the selected node.',
    permissions => {check => ['perm', '/nodes/{node}', ['Sys.Audit']]},
    parameters => {additionalProperties => 0, properties => {node => get_standard_option('pve-node')}},
    returns => {type => 'object', properties => {node => {type=>'string'}, version => {type=>'string'}}},
    code => sub {
        my ($param) = @_;
        my $node = PVE::INotify::nodename();
        die "ZRM_NODE_MISMATCH\n" unless ($param->{node}//'') eq $node;
        return {node=>$node, version=>'0.9.2-rc6'};
    },
});

__PACKAGE__->register_method({
    name => 'status', path => 'status', method => 'GET', protected => 1, proxyto => 'node',
    description => 'ZFS replication status, capabilities and persistent local alarm observations.',
    permissions => {check => ['perm', '/nodes/{node}', ['Sys.Audit']]},
    parameters => {additionalProperties => 0, properties => {node => get_standard_option('pve-node')}},
    returns => {type => 'object', additionalProperties => 1},
    code => sub {
        my ($param) = @_;
        my $node = PVE::INotify::nodename();
        die "ZRM_NODE_MISMATCH\n" unless ($param->{node}//'') eq $node;
        my ($fh, $raw, $pid);
        my $ok = eval {
            local %ENV = (PATH => '/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL => 'C');
            local $SIG{ALRM} = sub { die "ZRM_INVENTORY_TIMEOUT\n" };
            alarm(55);
            $pid = open($fh, '-|', '/usr/bin/python3', '-I', '/usr/lib/pve-zfs-replication-manager/api_entry.py')
                or die "ZRM_HELPER_UNAVAILABLE\n";
            $raw = '';
            while (1) {
                my $chunk;
                my $n = read($fh, $chunk, 8192);
                die "ZRM_INVENTORY_READ_FAILED\n" unless defined($n);
                last unless $n;
                $raw .= $chunk;
                die "ZRM_INVENTORY_TOO_LARGE\n" if length($raw) > 8_000_000;
            }
            close($fh) or die "ZRM_INVENTORY_FAILED\n";
            alarm(0);
            1;
        };
        my $error = $@;
        alarm(0);
        if (!$ok) {
            if (defined($fh) && defined(fileno($fh))) {
                kill 'KILL', $pid if $pid;
                close($fh);
            }
            die $error;
        }
        my $result = eval { decode_json($raw) };
        die "ZRM_INVENTORY_INVALID\n" unless ref($result) eq 'HASH' && ($result->{schema_version}//0) == 1;
        die "ZRM_NODE_MISMATCH\n" unless ($result->{node}//'') eq $node;
        return $result;
    },
});
1;

# PVE handles authenticated-session CSRF checks for POST. Only root@pam may
# manage engines/jobs; delegated Sys.Audit may mark onboarding as seen.
use PVE::RPCEnvironment;
use PVE::Tools;
use JSON::PP qw(encode_json);
use Encode qw(decode FB_DEFAULT);

sub _managed_helper {
    my ($op, $actor, $data, $task) = @_;
    my $raw='';
    local %ENV = (PATH => '/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL => 'C');
    PVE::Tools::run_command(
        ['/usr/bin/python3', '-I', '/usr/lib/pve-zfs-replication-manager/api_entry.py', $op],
        input => encode_json({actor=>$actor, data=>$data}), timeout => $task ? 1950 : 60,
        outfunc => sub {
            my ($line)=@_;
            if ($task) {
                $line=decode('UTF-8',$line,FB_DEFAULT) unless utf8::is_utf8($line);
                print "$line\n";
            }
            else { $raw.=$line; die "ZRM result too large\n" if length($raw)>100000; }
        },
    );
    return undef if $task;
    my $result=decode_json($raw);
    die (($result->{error}//'ZRM error')."\n") if ref($result) eq 'HASH' && exists($result->{error});
    return $result;
}

for my $operation (qw(plan-guest-set-schedule run-guest-set-schedule guest-set-catalog plan-guest-set run-guest-set plan-guest-set-restore run-guest-set-restore plan-guest-set-retire run-guest-set-retire pin-guest-set onboarding-seen plan-engine plan-job install-engine run-job plan-repeat repeat-job plan-schedule apply-schedule start-scheduled ack-alarm alarm-rule restore-catalog plan-restore run-restore checkpoint-catalog pin-checkpoint plan-retention apply-retention)) {
    my $op=$operation;
    __PACKAGE__->register_method({
        name=>$op, path=>$op, method=>'POST', protected=>1, proxyto=>'node',
        description=>'Explicit ZRM management step; plans must be previewed and confirmed before tasks.',
        permissions=>{check=>['perm','/nodes/{node}',[$op eq 'onboarding-seen' ? 'Sys.Audit' : 'Sys.Modify']]},
        parameters=>{additionalProperties=>0, properties=>{
            node=>get_standard_option('pve-node'),
            request=>{type=>'string',maxLength=>4096,optional=>1,default=>'{}'},
        }},
        returns=>{type=>'object',additionalProperties=>1},
        code=>sub {
            my ($p)=@_;
            my $rpc=PVE::RPCEnvironment::get();
            my $actor=$rpc->get_user();
            die "ZRM management requires root\@pam; API tokens refused\n"
                unless $op eq 'onboarding-seen' || $actor eq 'root@pam';
            my $data=decode_json($p->{request}//'{}');
            die "Invalid ZRM request\n" unless ref($data) eq 'HASH';
            if ($op eq 'run-guest-set-schedule' || $op eq 'run-guest-set-retire' || $op eq 'run-guest-set' || $op eq 'run-guest-set-restore' || $op eq 'install-engine' || $op eq 'run-job' || $op eq 'repeat-job' || $op eq 'apply-schedule' || $op eq 'start-scheduled' || $op eq 'run-restore' || $op eq 'apply-retention') {
                my $payload;
                if ($op eq 'start-scheduled') {
                    my ($job)=($data->{job}//'') =~ /\A(zrm-[a-f0-9]{12})\z/;
                    die "Invalid scheduled job\n" unless defined($job);
                    $payload={job=>$job};
                } else {
                    die "Confirmation required\n" unless $data->{confirm} && JSON::PP::is_bool($data->{confirm});
                    my ($token)=($data->{plan}//'') =~ /\A([a-f0-9]{32})\z/;
                    die "Invalid ZRM plan\n" unless defined($token);
                    $payload={plan=>$token,confirm=>JSON::PP::true};
                }
                my ($node)=($p->{node}//'') =~ /\A([A-Za-z0-9][A-Za-z0-9-]{0,62})\z/;
                die "Invalid node\n" unless defined($node);
                my $upid=$rpc->fork_worker('zrmmanage',$node,$actor,sub {
                    _managed_helper($op,$actor,$payload,1);
                },1);
                return {upid=>$upid};
            }
            return _managed_helper($op,$actor,$data,0);
        },
    });
}
1;

__PACKAGE__->register_method({
    name=>'job-details',path=>'job-details',method=>'GET',protected=>1,proxyto=>'node',
    permissions=>{check=>['perm','/nodes/{node}',['Sys.Modify']]},
    description=>'Root-only managed job history and bounded engine log tail.',
    parameters=>{additionalProperties=>0,properties=>{node=>get_standard_option('pve-node'),job=>{type=>'string',pattern=>'^zrm-[a-f0-9]{12}$'}}},
    returns=>{type=>'object',additionalProperties=>1},code=>sub {
        my ($p)=@_;my $actor=PVE::RPCEnvironment::get()->get_user();
        die "ZRM details require root\@pam\n" unless $actor eq 'root@pam';
        my ($job)=($p->{job}//'') =~ /\A(zrm-[a-f0-9]{12})\z/;die "Invalid job\n" unless defined($job);
        return _managed_helper('job-details',$actor,{job=>$job},0);
    },
});
for my $action (qw(status check install rollback)) {
    my $write = $action eq 'install' || $action eq 'rollback';
    my $fields = {node=>get_standard_option('pve-node'),channel=>{type=>'string',enum=>['stable','preview'],optional=>1}};
    $fields->{confirm} = {type=>'string',pattern=>'^[a-f0-9]{64}$'} if $write;
    __PACKAGE__->register_method({
        name=>"update_$action",path=>"update-$action",method=>$write?'POST':'GET',
        protected=>1,proxyto=>'node',description=>"MR update $action",
        permissions=>{check=>['perm','/nodes/{node}',[$write?'Sys.Modify':'Sys.Audit']]},
        parameters=>{additionalProperties=>0,properties=>$fields},
        returns=>{type=>'object',additionalProperties=>1},
        code=>sub {
            my ($p)=@_;
            my $actor=PVE::RPCEnvironment::get()->get_user();
            die "Permission denied\n" if $write && $actor ne 'root@pam';
            my $channel=$p->{channel}//'stable';
            die "Invalid channel\n" unless $channel =~ /\A(?:stable|preview)\z/;
            my @argv=('/usr/bin/python3','-IB','/usr/lib/pve-zfs-replication-manager/mr_update.py',$action,'--channel',$channel);
            if ($write) {
                die "Missing confirmation\n" unless ($p->{confirm}//'') =~ /\A[a-f0-9]{64}\z/;
                push @argv,'--confirm',$p->{confirm};
            }
            my $raw='';
            local %ENV=(PATH=>'/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL=>'C');
            PVE::Tools::run_command(\@argv,timeout=>45,noerr=>1,outfunc=>sub {
                $raw.=$_[0];die "Oversized output\n" if length($raw)>65536;
            });
            my $result=decode_json($raw);
            die "Update failed\n" if $write && $result->{error};
            delete $result->{confirm} if $actor ne 'root@pam';
            return $result;
        },
    });
}
1;
