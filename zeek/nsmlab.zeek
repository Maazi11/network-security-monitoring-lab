##! network-security-monitoring-lab: Zeek detections that raise notices (notice.log).
##! Loaded in CI with:  zeek -C -r traffic/lab-capture.pcap LogAscii::use_json=T local zeek/nsmlab.zeek

@load base/frameworks/notice
@load base/protocols/dns
@load base/protocols/http

module NSMLab;

export {
	redef enum Notice::Type += {
		## Many DNS queries with a very long first label to one parent domain.
		DNS_Tunnel_Suspected,
		## HTTP Basic credentials sent over unencrypted HTTP.
		Cleartext_HTTP_Basic_Auth,
	};
	## Minimum length of the first DNS label to count as "long".
	const long_label_len = 40 &redef;
	## Long-label queries per source and parent domain before a notice is raised.
	const long_query_threshold = 10 &redef;
}

global long_queries: table[addr, string] of count &default=0 &create_expire=10min;

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
	{
	local parts = split_string(query, /\./);
	if ( |parts| < 3 || |parts[0]| < long_label_len )
		return;
	local parent = cat(parts[|parts| - 2], ".", parts[|parts| - 1]);
	local src = c$id$orig_h;
	++long_queries[src, parent];
	if ( long_queries[src, parent] == long_query_threshold )
		NOTICE([$note=DNS_Tunnel_Suspected, $conn=c,
		        $msg=fmt("%d DNS queries with a first label of >= %d characters to %s", long_query_threshold, long_label_len, parent),
		        $sub=parent, $identifier=cat(src, parent)]);
	}

event http_header(c: connection, is_orig: bool, original_name: string, name: string, value: string)
	{
	if ( is_orig && name == "AUTHORIZATION" && /^[Bb][Aa][Ss][Ii][Cc] / in value )
		NOTICE([$note=Cleartext_HTTP_Basic_Auth, $conn=c,
		        $msg=fmt("HTTP Basic credentials sent in cleartext to %s:%s", c$id$resp_h, c$id$resp_p),
		        $identifier=cat(c$id$orig_h, c$id$resp_h, c$id$resp_p)]);
	}
