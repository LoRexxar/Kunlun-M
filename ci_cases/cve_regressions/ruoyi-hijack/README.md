# CVE-2024-57521 negative control (Fix 172c, bare-name call-site hijack)

`HijackService.create(String sql)` has NO callers.  Its parameter reaches the
MyBatis `${sql}` sink (nominated in this directory), but nothing feeds it:
before Fix 172c the 52t-2 same-name call-site fallback bound the unrelated
static call `WorkbookFactory.create(is)` (ExcelLikeUtil.java, InputStream
source) onto it and fabricated a controllable verdict.  The class-qualified
receiver names a DIFFERENT class, so it is never a call site of
`HijackService.create` — `HijackService.java` must stay at 0 rows of CVI 6071.
`HijackController.java` is the live positive in the same scan: a Spring
handler parameter flowing into the same nominated mapper sink must report.
