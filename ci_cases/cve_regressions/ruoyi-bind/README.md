# CVE-2024-57521 negative control (Fix 172a, MyBatis `${}` vs `#{}`)

Same chain shape as `../ruoyi/` (Spring `@PostMapping create(String sql)` →
`SQLUtils.parseStatements` → `createTableStatement.toString()` → service →
`genTableMapper.createTable(sql)`), but the mapper statement binds the
parameter through a prepared-statement `#{sql}` instead of interpolating
`${sql}`.  `#{}` is not a SQL surface: the mapper method must NOT be
nominated as a CVI 6071 sink, so `GenBindServiceImpl.java` must stay at 0.
