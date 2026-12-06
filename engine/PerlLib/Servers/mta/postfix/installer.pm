=head1 NAME

 Servers::mta::postfix::installer - i-MSCP Postfix MTA server installer implementation

=cut

# i-MSCP - internet Multi Server Control Panel
# Copyright (C) 2010-2019 by internet Multi Server Control Panel
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

package Servers::mta::postfix::installer;

use strict;
use warnings;
use iMSCP::Boolean;
use iMSCP::Debug qw/ debug error /;
use iMSCP::Dir;
use iMSCP::Execute 'execute';
use iMSCP::EventManager;
use iMSCP::File;
use iMSCP::Getopt;
use iMSCP::Net;
use iMSCP::Service;
use iMSCP::SystemGroup;
use iMSCP::SystemUser;
use iMSCP::TemplateParser 'process';
use Servers::mta::postfix;
use version;
use parent 'Common::SingletonClass';

=head1 DESCRIPTION

 i-MSCP Postfix MTA server installer implementation.

=head1 PUBLIC METHODS

=over 4

=item preinstall( )

 Pre-installation tasks

 Return int 0 on success, other on failure

=cut

sub preinstall
{
    my ( $self ) = @_;

    #my $rs = $self->{'mta'}->stop();
    my $rs = $self->_createUserAndGroup();
    $rs ||= $self->_makeDirs();
}

=item install( )

 Installation tasks

 Return int 0 on success, other on failure

=cut

sub install
{
    my ( $self ) = @_;

    my $rs = $self->_setPostfixVersion();
    $rs ||= $self->_createPostfixMaps();
    $rs ||= $self->_buildConf();
    $rs ||= $self->_buildAliasesDb();
    $rs ||= $self->_oldEngineCompatibility();
}

=item postinstall( )

 Post-installation tasks

 Return int 0 on success, other on failure

=cut

sub postinstall
{
    my ( $self ) = @_;

    local $@;
    eval { iMSCP::Service->getInstance()->enable(
        $self->{'config'}->{'MTA_SNAME'}
    ); };
    if ( $@ ) {
        error( $@ );
        return 1;
    }

    $self->{'events'}->register(
        'beforeSetupRestartServices',
        sub {
            push @{ $_[0] },
                [
                    sub {
                        for my $map ( keys %{ $self->{'mta'}->{'_postmap'} } ) {
                            if ( $self->{'_maps'}->{$map} ) {
                                my $rs = $self->{'_maps'}->{$map}->mode( 0640 );
                                last if $rs;
                            }

                            my $rs = $self->{'mta'}->postmap( $map );
                            return $rs if $rs;
                        }

                        $self->{'mta'}->restart();
                    },
                    'Postfix'
                ];
            0;
        },
        6
    );
}

=back

=head1 PRIVATE METHODS

=over 4

=item _init( )

 Initialize instance

 Return Servers::mta::postfix::installer

=cut

sub _init
{
    my ( $self ) = @_;

    $self->{'events'} = iMSCP::EventManager->getInstance();
    $self->{'mta'} = Servers::mta::postfix->getInstance();
    $self->{'cfgDir'} = "$::imscpConfig{'CONF_DIR'}/postfix";
    $self->{'config'} = $self->{'mta'}->{'config'};
    $self;
}

=item _createUserAndGroup( )

 Create vmail user and mail group

 Return int 0 on success, other on failure

=cut

sub _createUserAndGroup
{
    my ( $self ) = @_;

    my $rs = iMSCP::SystemGroup->getInstance()->addSystemGroup(
        $self->{'config'}->{'MTA_MAILBOX_GID_NAME'}, TRUE
    );
    return $rs if $rs;

    my $systemUser = iMSCP::SystemUser->new(
        username => $self->{'config'}->{'MTA_MAILBOX_UID_NAME'},
        group    => $self->{'config'}->{'MTA_MAILBOX_GID_NAME'},
        comment  => 'vmail user',
        home     => $self->{'config'}->{'MTA_VIRTUAL_MAIL_DIR'},
        system   => TRUE
    );
    $rs = $systemUser->addSystemUser();
    $rs ||= $systemUser->addToGroup( $::imscpConfig{'IMSCP_GROUP'} );
}

=item _makeDirs( )

 Create directories

 Return int 0 on success, other on failure

=cut

sub _makeDirs
{
    my ( $self ) = @_;

    my @directories = (
        [
            # eg. /etc/postfix/imscp
            $self->{'config'}->{'MTA_VIRTUAL_CONF_DIR'},
            $::imscpConfig{'ROOT_USER'},
            $::imscpConfig{'ROOT_GROUP'},
            0750
        ],
        [
            # eg. /var/mail/virtual
            $self->{'config'}->{'MTA_VIRTUAL_MAIL_DIR'},
            $self->{'config'}->{'MTA_MAILBOX_UID_NAME'},
            $self->{'config'}->{'MTA_MAILBOX_GID_NAME'},
            0750
        ]
    );

    my $rs = $self->{'events'}->trigger( 'beforeMtaMakeDirs', \@directories );
    return $rs if $rs;

    local $@;
    eval {
        # Make sure to start with clean directory
        iMSCP::Dir->new( dirname => $self->{'config'}->{'MTA_VIRTUAL_CONF_DIR'} )->remove();

        for my $dir ( @directories ) {
            iMSCP::Dir->new( dirname => $dir->[0] )->make( {
                user           => $dir->[1],
                group          => $dir->[2],
                mode           => $dir->[3],
                fixpermissions => iMSCP::Getopt->fixPermissions
            } );
        }
    };
    if ( $@ ) {
        error( $@ );
        return 1;
    }

    $self->{'events'}->trigger( 'afterMtaMakeDirs' );
}

=item _buildConf( )

 Build configuration file

 Return int 0 on success, other on failure

=cut

sub _buildConf
{
    my ( $self ) = @_;

    my $rs = $self->{'events'}->trigger( 'beforeMtaBuildConf' );
    $rs ||= $self->_buildMasterCfFile();
    $rs ||= $self->_buildMainCfFile();
    $rs ||= $self->{'events'}->trigger( 'afterMtaBuildConf' );
}

=item _setPostfixVersion( )

 Set Postfix version

 Return 0 on success, other on failure

=cut

sub _setPostfixVersion
{
    my ( $self ) = @_;

    my $rs = execute(
        [ 'postconf', '-d', '-h', 'mail_version' ],
        \my $stdout,
        \my $stderr
    );
    debug( $stderr || 'Unknown error' ) if $rs;
    return $rs if $rs;

    if ( $stdout !~ m/^([\d.]+)/ ) {
        error( "Couldn't guess Postfix version" );
        return 1;
    }

    $self->{'config'}->{'POSTFIX_VERSION'} = $stdout;
    debug( sprintf( 'Postfix version set to: %s', $stdout ));
    0;
}

=item _createPostfixMaps( )

 Ceate postfix maps

 Return int 0 on success, other on failure

=cut

sub _createPostfixMaps
{
    my ( $self ) = @_;

    my @lookupTables = (
        $self->{'config'}->{'MTA_VIRTUAL_ALIAS_HASH'},
        $self->{'config'}->{'MTA_VIRTUAL_DMN_HASH'},
        $self->{'config'}->{'MTA_VIRTUAL_MAILBOX_HASH'},
        $self->{'config'}->{'MTA_TRANSPORT_HASH'},
        $self->{'config'}->{'MTA_RELAY_HASH'}
    );

    my $rs = $self->{'events'}->trigger(
        'beforeCreatePostfixMaps', \@lookupTables
    );
    return $rs if $rs;

    for ( @lookupTables ) {
        $rs = $self->{'mta'}->addMapEntry( $_ );
        return $rs if $rs;
    }

    $self->{'events'}->trigger( 'afterCreatePostfixMaps', \@lookupTables );
}

=item _buildAliasesDb( )

 Build aliases database

 Return int 0 on success, other on failure

=cut

sub _buildAliasesDb
{
    my ( $self ) = @_;

    my $rs = $self->{'events'}->trigger( 'beforeMtaBuildAliasesDb' );
    $rs ||= $self->{'events'}->trigger(
        'onLoadTemplate', 'postfix', 'aliases', \my $cfgTpl, {}
    );
    return $rs if $rs;

    unless ( defined $cfgTpl ) {
        $cfgTpl = iMSCP::File->new(
            filename => $self->{'config'}->{'MTA_LOCAL_ALIAS_HASH'}
        )->get();
        $cfgTpl = '' unless defined $cfgTpl;
    }

    $rs = $self->{'events'}->trigger(
        'beforeMtaBuildAliasesDbFile', \$cfgTpl, 'aliases'
    );
    return $rs if $rs;

    # Add alias for local root user
    $cfgTpl =~ s/^root:.*\n//gim;
    $cfgTpl .= 'root: ' . ::setupGetQuestion( 'DEFAULT_ADMIN_ADDRESS' ) . "\n";

    $rs = $self->{'events'}->trigger(
        'afterMtaBuildAliasesDbFile', \$cfgTpl, 'aliases'
    );
    return $rs if $rs;

    my $file = iMSCP::File->new(
        filename => $self->{'config'}->{'MTA_LOCAL_ALIAS_HASH'}
    );
    $file->set( $cfgTpl );

    $rs = $file->save();
    return $rs if $rs;

    $rs = execute( 'newaliases', \my $stdout, \my $stderr );
    debug( $stdout ) if $stdout;
    error( $stderr || 'Unknown error' ) if $rs;

    $rs ||= $self->{'events'}->trigger( 'afterMtaBuildAliasesDb' );
}

=item _buildMasterCfFile( )

 Build master.cf file

 Return int 0 on success, other on failure

=cut

sub _buildMasterCfFile
{
    my ( $self ) = @_;

    my $data = {
        MTA_MAILBOX_UID_NAME => $self->{'config'}->{'MTA_MAILBOX_UID_NAME'},
        IMSCP_GROUP          => $::imscpConfig{'IMSCP_GROUP'},
        ARPL_PATH            => $::imscpConfig{'ROOT_DIR'} . "/engine/messenger/imscp-arpl-msgr"
    };

    my $rs = $self->{'events'}->trigger(
        'onLoadTemplate', 'postfix', 'master.cf', \my $cfgTpl, $data
    );
    return $rs if $rs;

    unless ( defined $cfgTpl ) {
        return 1 unless defined(
            $cfgTpl = iMSCP::File->new(
                filename => "$self->{'cfgDir'}/master.cf"
            )->get()
        );
    }

    $rs = $self->{'events'}->trigger(
        'beforeMtaBuildMasterCfFile', \$cfgTpl, 'master.cf'
    );
    return $rs if $rs;

    $cfgTpl = process( $data, $cfgTpl );

    $rs = $self->{'events'}->trigger(
        'afterMtaBuildMasterCfFile', \$cfgTpl, 'master.cf'
    );
    return $rs if $rs;

    my $file = iMSCP::File->new(
        filename => $self->{'config'}->{'POSTFIX_MASTER_CONF_FILE'}
    );
    $file->set( $cfgTpl );
    $file->save();
}

=item _buildMainCfFile( )

 Build main.cf file

 Return int 0 on success, other on failure

=cut

sub _buildMainCfFile
{
    my ( $self ) = @_;

    my $baseServerIp = ::setupGetQuestion( 'BASE_SERVER_IP' );
    my $baseServerIpType = iMSCP::Net->getInstance->getAddrVersion(
        $baseServerIp
    );
    my $gid = getgrnam( $self->{'config'}->{'MTA_MAILBOX_GID_NAME'} );
    my $uid = getpwnam( $self->{'config'}->{'MTA_MAILBOX_UID_NAME'} );
    my $hostname = ::setupGetQuestion( 'SERVER_HOSTNAME' );
    my $data = {
        MTA_INET_PROTOCOLS       => $baseServerIpType,
        MTA_SMTP_BIND_ADDRESS    => $baseServerIpType eq 'ipv4' && $baseServerIp ne '0.0.0.0'
            ? $baseServerIp : '',
        MTA_SMTP_BIND_ADDRESS6   => $baseServerIpType eq 'ipv6' ? $baseServerIp : '',
        MTA_HOSTNAME             => $hostname,
        MTA_LOCAL_DOMAIN         => "$hostname.local",
        MTA_VERSION              => $::imscpConfig{'Version'},
        MTA_TRANSPORT_HASH       => $self->{'config'}->{'MTA_TRANSPORT_HASH'},
        MTA_LOCAL_MAIL_DIR       => $self->{'config'}->{'MTA_LOCAL_MAIL_DIR'},
        MTA_LOCAL_ALIAS_HASH     => $self->{'config'}->{'MTA_LOCAL_ALIAS_HASH'},
        MTA_VIRTUAL_MAIL_DIR     => $self->{'config'}->{'MTA_VIRTUAL_MAIL_DIR'},
        MTA_VIRTUAL_DMN_HASH     => $self->{'config'}->{'MTA_VIRTUAL_DMN_HASH'},
        MTA_VIRTUAL_MAILBOX_HASH => $self->{'config'}->{'MTA_VIRTUAL_MAILBOX_HASH'},
        MTA_VIRTUAL_ALIAS_HASH   => $self->{'config'}->{'MTA_VIRTUAL_ALIAS_HASH'},
        MTA_RELAY_HASH           => $self->{'config'}->{'MTA_RELAY_HASH'},
        MTA_MAILBOX_MIN_UID      => $uid,
        MTA_MAILBOX_UID          => $uid,
        MTA_MAILBOX_GID          => $gid
    };

    my $rs = $self->{'events'}->trigger(
        'onLoadTemplate', 'postfix', 'main.cf', \my $cfgTpl, $data
    );
    return $rs if $rs;

    unless ( defined $cfgTpl ) {
        return 1 unless defined(
            $cfgTpl = iMSCP::File->new(
                filename => "$self->{'cfgDir'}/main.cf"
            )->get()
        );
    }

    $rs = $self->{'events'}->trigger(
        'beforeMtaBuildMainCfFile', \$cfgTpl, 'main.cf'
    );
    return $rs if $rs;

    $cfgTpl = process( $data, $cfgTpl );

    $rs = $self->{'events'}->trigger(
        'afterMtaBuildMainCfFile', \$cfgTpl, 'main.cf'
    );
    return $rs if $rs;

    my $file = iMSCP::File->new(
        filename => $self->{'config'}->{'POSTFIX_CONF_FILE'}
    );
    $file->set( $cfgTpl );

    $rs = $file->save();
    return $rs if $rs;

    # Version specific parameters (independent of TLS)
    $rs = $self->{'events'}->register( 'afterMtaBuildConf', sub {
        my %params;

        if ( version->parse( $self->{'config'}->{'POSTFIX_VERSION'} ) >= version->parse( '2.10.0' ) ) {
            # Defense in depth: don't rely only on smtpd_recipient_restrictions
            # (which a listener or plugin could rewrite) to prevent relaying
            $params{'smtpd_relay_restrictions'} = {
                action => 'replace',
                values => [
                    'permit_mynetworks', 'permit_sasl_authenticated',
                    'reject_unauth_destination'
                ]
            };
        }

        # Without explicit compatibility level, Postfix >= 3.0 assumes level
        # 0 and logs warnings about backwards-compatible default settings.
        # Postfix >= 3.6 warns for any level lower than 3.6. All parameters
        # affected by the compatibility level are explicitly set by i-MSCP,
        # and all master.cf entries have an explicit chroot value.
        my $postfixVersion = version->parse( $self->{'config'}->{'POSTFIX_VERSION'} );
        if ( $postfixVersion >= version->parse( '3.6.0' ) ) {
            $params{'compatibility_level'} = {
                action => 'replace',
                values => [ '3.6' ]
            };
        } elsif ( $postfixVersion >= version->parse( '3.0.0' ) ) {
            $params{'compatibility_level'} = {
                action => 'replace',
                values => [ '2' ]
            };
        }

        return 0 unless %params;
        $self->{'mta'}->postconf( %params );
    } );
    return $rs if $rs;

    # Add TLS parameters if required
    return 0 unless ::setupGetQuestion( 'SERVICES_SSL_ENABLED' ) eq 'yes';

    $self->{'events'}->register( 'afterMtaBuildConf', sub {
        my %params = (
            # Post-quantum key exchange: offer and prefer the X25519MLKEM768
            # hybrid (ML-KEM-768 + X25519) on TLS 1.3, with classical groups as
            # fallback. Global parameter: applies to both smtpd (25/465/587) and
            # the smtp client. Postfix overrides OpenSSL's default group list
            # from this value, so the hybrid MUST be listed here for it to be
            # offered. Requires OpenSSL >= 3.5 (Debian 13); on older OpenSSL the
            # unknown name is skipped with a warning and the classical groups
            # still apply.
            tls_eecdh_auto_curves            => {
                action => 'replace',
                values => [ 'X25519MLKEM768', 'X25519', 'X448', 'prime256v1', 'secp384r1', 'secp521r1' ]
            },
            # smtpd TLS parameters (opportunistic)
            smtpd_tls_security_level         => {
                action => 'replace',
                values => [ 'may' ]
            },
            smtpd_tls_ciphers                => {
                action => 'replace',
                values => [ 'high' ]
            },
            smtpd_tls_exclude_ciphers        => {
                action => 'replace',
                values => [ 'aNULL', 'MD5' ]
            },
            smtpd_tls_protocols              => {
                action => 'replace',
                values => [ '!SSLv2', '!SSLv3', '!TLSv1', '!TLSv1.1' ]
            },
            smtpd_tls_loglevel               => {
                action => 'replace',
                values => [ '0' ]
            },
            smtpd_tls_cert_file              => {
                action => 'replace',
                values => [ "$::imscpConfig{'CONF_DIR'}/imscp_services.pem" ]
            },
            smtpd_tls_key_file               => {
                action => 'replace',
                values => [ "$::imscpConfig{'CONF_DIR'}/imscp_services.pem" ]
            },
            # Security: only offer SASL authentication over TLS
            smtpd_tls_auth_only              => {
                action => 'replace',
                values => [ 'yes' ]
            },
            # Security: mandatory TLS (submissions, port 465) - no TLS < 1.2
            smtpd_tls_mandatory_protocols    => {
                action => 'replace',
                values => [ '>=TLSv1.2' ]
            },
            smtpd_tls_mandatory_ciphers      => {
                action => 'replace',
                values => [ 'high' ]
            },
            smtpd_tls_received_header        => {
                action => 'replace',
                values => [ 'yes' ]
            },
            smtpd_tls_session_cache_database => {
                action => 'replace',
                values => [ 'btree:/var/lib/postfix/smtpd_scache' ]
            },
            smtpd_tls_session_cache_timeout  => {
                action => 'replace',
                values => [ '3600s' ]
            },
            # smtp TLS parameters (opportunistic)
            smtp_tls_security_level          => {
                action => 'replace',
                values => [ 'may' ]
            },
            smtp_tls_ciphers                 => {
                action => 'replace',
                values => [ 'high' ]
            },
            smtp_tls_exclude_ciphers         => {
                action => 'replace',
                values => [ 'aNULL', 'MD5' ]
            },
            smtp_tls_protocols               => {
                action => 'replace',
                values => [ '!SSLv2', '!SSLv3', '!TLSv1', '!TLSv1.1' ]
            },
            smtp_tls_loglevel                => {
                action => 'replace',
                values => [ '0' ]
            },
            smtp_tls_CAfile                  => {
                action => 'replace',
                values => [ '/etc/ssl/certs/ca-certificates.crt' ]
            },
            smtp_tls_session_cache_database  => {
                action => 'replace',
                values => [ 'btree:/var/lib/postfix/smtp_scache' ]
            } );

        $self->{'mta'}->postconf( %params );
    }
    );
}

=item _oldEngineCompatibility( )

 Remove old files

 Return int 0 on success, other on failure

=cut

sub _oldEngineCompatibility
{
    my ( $self ) = @_;

    return 0 unless -f "$self->{'cfgDir'}/postfix.old.data";

    iMSCP::File->new(
        filename => "$self->{'cfgDir'}/postfix.old.data"
    )->delFile();
}

=back

=head1 AUTHOR

 Laurent Declercq <l.declercq@nuxwin.com>

=cut

1;
__END__
