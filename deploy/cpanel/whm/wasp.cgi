#!/usr/local/cpanel/3rdparty/bin/perl
# WHM > Plugins > WASP: every WASP install on the server, for root, read
# only. The table comes from `/usr/local/libexec/wasp-whm whm list`, which
# reads cPanel's own account files and probes each account as that account.
# This wrapper only checks who is asking and puts the table in WHM's frame.
# WASP_INSTALL_ROOT puts the whole server under a folder, for trying it out,
# as install.sh does.
use strict;
use warnings;
use lib '/usr/local/cpanel';
use Whostmgr::ACLS ();

Whostmgr::ACLS::init_acls();
if ( !Whostmgr::ACLS::hasroot() ) {
    print "Status: 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nThe WASP page is for root.\n";
    exit 0;
}
my $method = $ENV{REQUEST_METHOD} // 'GET';
if ( $method ne 'GET' && $method ne 'HEAD' ) {
    print "Status: 405 Method Not Allowed\r\nAllow: GET\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nThis page changes nothing.\n";
    exit 0;
}

# The list, run with no shell between.
my $bin = ( $ENV{WASP_INSTALL_ROOT} // '' ) . '/usr/local/libexec/wasp-whm';
my $body = '';
if ( open( my $fh, '-|', $bin, 'whm', 'list' ) ) {
    local $/;
    $body = <$fh> // '';
    close $fh;
}
$body = "<p>The check could not run: is /usr/local/libexec/wasp-whm there?</p>\n" if $body eq '';

print "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n\r\n";
my $framed = eval {
    require Whostmgr::HTMLInterface;
    Whostmgr::HTMLInterface::defheader( 'WASP', '', '/cgi/wasp/wasp.cgi' );
    print $body;
    Whostmgr::HTMLInterface::deffooter();
    1;
};
if ( !$framed ) {
    print "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>WASP</title></head><body>\n<p><a href=\"../../\">Back to WHM</a></p>\n<h1>WASP</h1>\n$body</body></html>\n";
}
