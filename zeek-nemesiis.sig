# Zeek signature framework. Load with: zeek -r capture.pcap -s zeek-nemesiis.sig
signature pti-nemesiis-winsxs-carrier {
  ip-proto == tcp
  http-request /.*[aA][sS][pP][nN][eE][tT]_[wW][eE][bB][aA][dD][mM][iI][nN]_[bB]03[fF]5[fF]7[fF]11[dD]50[aA]3[aA].*/
  event "PTI NemesIIS WinSxS aspnet_webadmin carrier page in URI (CVE-2026-142748)"
}
signature pti-nemesiis-tripledot-run {
  ip-proto == tcp
  http-request /.*(\/\.\.\.){7,}\/.*/
  event "PTI NemesIIS 7 or more triple-dot segments in URI (CVE-2026-142748 triage)"
}
