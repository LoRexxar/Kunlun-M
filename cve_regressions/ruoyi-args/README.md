# CVE-2024-57521 control (Fix 172a, `${}` arg-position gate on a multi-parameter mapper)

`GenArgsMapper.updateComment(@Param("comment") String, @Param("tableName") String)`
maps to

```xml
update gen_table set table_comment = #{comment} where table_name = '${tableName}'
```

Only the SECOND parameter (`tableName`) is interpolated through `${}`; the
FIRST (`comment`) is a prepared-statement `#{}` bind and is never a SQL
surface.  Putting the bind first is what makes the control falsifiable: the
CVI 6071 arg0-const veto alone gives the wrong answer on BOTH shapes.

* `BindFirstController.java` — Spring handler parameter `comment` flows into
  the `#{}` bind (arg0) while the `${}` argument is a constant: must stay at
  **0** rows of CVI 6071 (FORBIDDEN).  Gate dead: reports (takeover A/B
  2026-12-04, row at BindFirstController.java:18, task 8997).
* `DollarController.java` — Spring handler parameter `tableName` flows into
  the `${}` argument (arg1) while the `#{}` argument is a constant: must
  report **1** row at the mapper call (line 18).  Gate live: tasks 8999/9000
  (deterministic).  Gate dead, both arguments walked: the arg0 const veto
  made the row flicker (8997 reported, 8998 dropped).

Takeover finding (2026-12-04): the inherited gate had two defects that made
it a silent no-op — it looked the receiver-qualified sink name up in the
fully-qualified ``namespace.id`` index (never a hit), and
``_vattr`` was not imported in the scanner helper (NameError swallowed by
the defensive ``except``).  ``ci_cases/cve_regressions/ruoyi-args`` exists
precisely to keep the gate observable.

Synthetic control (not byte-faithful corpus): the two call sites share the
same mapper method, so the gate is exercised in both directions in one scan.
