"""
JAVA 内置函数/方法可控性知识库

为静态分析引擎提供该语言内置函数的返回值可控性信息，避免对已知函数进行不必要的函数体分析。

知识条目结构:
    {"函数名": {"passthrough": [参数位置列表], "safe": bool}}

    - passthrough: 返回值依赖哪些参数的位置（0-indexed）。
      [] 表示返回值与输入参数无关（如 len() 返回整数）。
    - safe: True 表示该函数做了有效安全过滤，返回值不再构成安全威胁。
    - param_flow: 参数间数据流映射 {输出参数索引: 输入参数索引}（可选）。
      值可以是 int（参数位置）或 str（隐式源如 "stdin"）。
"""
from typing import Dict, List, Optional, Union

# {"函数名": {"passthrough": [参数位置列表], "safe": bool}}
KNOWLEDGE: Dict[str, Dict[str, Union[List[int], bool]]] = {
        # ===== String 方法（透传 this） =====
        "toUpperCase":      {"passthrough": [0], "safe": False},
        "toLowerCase":      {"passthrough": [0], "safe": False},
        "trim":             {"passthrough": [0], "safe": False},
        "strip":            {"passthrough": [0], "safe": False},
        "stripLeading":     {"passthrough": [0], "safe": False},
        "stripTrailing":    {"passthrough": [0], "safe": False},
        "replace":          {"passthrough": [0], "safe": False},
        "replaceAll":       {"passthrough": [0], "safe": False},
        "replaceFirst":     {"passthrough": [0], "safe": False},
        "substring":        {"passthrough": [0], "safe": False},
        "split":            {"passthrough": [0], "safe": False},
        "concat":           {"passthrough": [0], "safe": False},
        "toString":         {"passthrough": [0], "safe": False},
        "valueOf":          {"passthrough": [0], "safe": False},
        "format":           {"passthrough": [1], "safe": False},
        "getBytes":         {"passthrough": [0], "safe": False},
        # ===== Fix 133 (CVE-2026-123551): typed-receiver String transforms.
        # The bare entries above model the RECEIVER string as positional
        # arg 0 (PHP/JS style). For java arg-bearing transforms the
        # positional index points at the WRONG argument — String.substring
        # (beginIndex) is a number, the tainted content flows from the
        # RECEIVER. knowledge_bridge's typed lookup (_receiver_typed_lookup
        # name, Fix 79) produces "String.<method>" from the receiver's
        # DECLARED java_type, so these entries win over the bare form and
        # annotate receiver flow (taint_receiver_pt) instead. OpenAM
        # RelayState chain: resource = newUrl.substring(idx) died as
        # code=3 'unresolved substring' before this entry.
        "String.substring":     {"passthrough": ["this"], "safe": False},
        # Fix 140 (CVE-2026-45794): OpenAM CTS persisted-token read —
        # second-order source. The Core Token Service is OpenAM's
        # persistence store; push-notification message tokens are written
        # by UNAUTHENTICATED flows — SnsMessageResource.addRegistrationInfo
        # serialises the anonymous SNS callback's actionContent straight
        # into Token.setBlob (SnsMessageResource.java:239 @07e402c3). After
        # the messageId expires from the in-memory dispatcher,
        # attemptFromCTS reads the token back and treats top-level blob
        # keys as Java class names for Class.forName + Jackson deserialise
        # (GHSA-pp89-732f-3g8q, fix ca15cba9 = PUSH_PREDICATES allowlist).
        # "CTSPersistentStore.read" is a TYPE-qualified entry resolved via
        # the Fix 79/133c typed-receiver lookup (receiver declared
        # `private final CTSPersistentStore coreTokenService`) — same
        # discipline as Retrofit2SyncCall.execute (Fix 79 family):
        # fetch-API boundary of an external-writable store, never a
        # bare-name source ("read" stays unmatched).
        "CTSPersistentStore.read": {"passthrough": [], "safe": False, "source": True},
        # Fix 140b (CVE-2026-45794): the CTS read chain's library
        # boundaries, QUALIFIED-only (typed lookup / static full name) —
        # org.forgerock.json.JsonValue.asMap() returns the receiver's
        # underlying Map (receiver passthrough, same shape as
        # Map.entrySet); Token.getBlob() returns the receiver's stored
        # blob bytes; JsonValueBuilder.toJsonValue(String) parses its arg
        # into the JsonValue (arg-0 passthrough).  Without these the
        # intra-procedural chain read->getBlob->toJsonValue->asMap->getKey
        # ->Class.forName dies as 'unresolved method asMap' (receiver-only
        # unresolved calls have no arg-passthrough heuristic; Fix 137h's
        # container-read rescue is scoped to 'get').
        "JsonValue.asMap":              {"passthrough": ["this"], "safe": False},
        "Token.getBlob":                {"passthrough": ["this"], "safe": False},
        "JsonValueBuilder.toJsonValue": {"passthrough": [0], "safe": False},
        "String.replace":       {"passthrough": ["this"], "safe": False},
        "String.replaceAll":    {"passthrough": ["this"], "safe": False},
        "String.replaceFirst":  {"passthrough": ["this"], "safe": False},
        "String.split":         {"passthrough": ["this"], "safe": False},
        "String.concat":        {"passthrough": ["this"], "safe": False},
        "String.getBytes":      {"passthrough": ["this"], "safe": False},
        "toCharArray":      {"passthrough": [0], "safe": False},
        "intern":           {"passthrough": [0], "safe": False},
        "indent":           {"passthrough": [0], "safe": False},
        "stripIndent":      {"passthrough": [0], "safe": False},
        "translateEscapes": {"passthrough": [0], "safe": False},
        "formatted":        {"passthrough": [0], "safe": False},
        "join":             {"passthrough": [1], "safe": False},
        "repeat":           {"passthrough": [0], "safe": False},
        "copyValueOf":      {"passthrough": [0], "safe": False},
        "contentEquals":    {"passthrough": [], "safe": True},
        "subSequence":      {"passthrough": [0], "safe": False},

        # ===== Builder 终结器（Fix 180b, CVE-2026-65874 Apache Fineract）=====
        # `Type.builder().setter(tainted).build()` — the GoF/Lombok builder
        # convention: build() returns an object ASSEMBLED FROM THE RECEIVER'S
        # (builder's) state, which the fluent setters populated with their
        # args.  The fluent chain is modelled as stub-bound unresolved calls
        # linked receiver→call by dfg edges; the analyzer's unresolved-call
        # passthrough only consults positional ARGS, so a terminal link with
        # no args (`.build()`) — or a trailing link whose own arg is clean
        # (`.staffId(Long)`) — recorded "unresolved method — return
        # inconclusive" and skipped the receiver chain, killing every
        # builder-carried taint (Fineract CentersApiResource:213-216
        # SearchParameters.builder()...orderBy(@QueryParam orderBy)...build()
        # → CenterReadPlatformServiceImpl:356 `order by getOrderBy()` →
        # :371 jdbcTemplate.query: 0 rows on the 1.15.0 tree).  Index [0] on
        # a zero-arg java call means the RECEIVER (Fix 81 doctrine, same as
        # toString/trim), so the existing Rule 4c receiver trace carries the
        # builder state across the terminal; with an arg (`UriBuilder
        # .build(Object... vars)`) the positional meaning is the right one.
        "build":            {"passthrough": [0], "safe": False},

        # ===== JDK 接口访问器（receiver 声明类型限定，Fix 79 CVE-2026-32613）=====
        # Map.Entry.getValue/getKey 与 Map.entrySet 是容器元素透传：返回值
        # 派生自 receiver 持有的数据。仅当 receiver 声明类型可解析为
        # Map.Entry/Map 时才命中（knowledge_bridge 的 typed lookup），
        # 不做裸名 getValue 白名单（领域 getter 大量撞名）。
        "Map.Entry.getValue": {"passthrough": ["this"], "safe": False},
        "Map.Entry.getKey":   {"passthrough": ["this"], "safe": False},
        "Map.entrySet":       {"passthrough": ["this"], "safe": False},
        "Map.Entry.setValue": {"passthrough": [0], "safe": False},
        # java.util.function 函数式接口分发：结果 = lambda(arg)，参数透传。
        # 闭包捕获变量经 receiver 流入（如 identity 直通）。
        "Function.apply":          {"passthrough": [0], "safe": False},
        "BiFunction.apply":        {"passthrough": [0, 1], "safe": False},
        "UnaryOperator.apply":     {"passthrough": [0], "safe": False},
        "Predicate.test":          {"passthrough": [0], "safe": False},
        "Supplier.get":            {"passthrough": ["this"], "safe": False},
        "Consumer.accept":         {"passthrough": [0], "safe": False},
        "Function.identity":       {"passthrough": ["this"], "safe": False},
        # Jackson ObjectMapper：convertValue/readValue/treeToValue 的返回值
        # 是入参对象的同构拷贝（CVE-2026-32613 echo 把 ExpectedArtifact 转
        # Map 后交 SpEL 求值）。
        "ObjectMapper.convertValue": {"passthrough": [0], "safe": False},
        "ObjectMapper.readValue":    {"passthrough": [0], "safe": False},
        "ObjectMapper.treeToValue":  {"passthrough": [0], "safe": False},
        # Collection→Stream：stream() 的元素就是 receiver 集合的元素
        # （receiver 声明类型限定命中，链式 xs.stream().map(x->…) 的
        # 元素流回溯经此穿过 stream 调用节点）。
        "Collection.stream": {"passthrough": ["this"], "safe": False},
        "List.stream":       {"passthrough": ["this"], "safe": False},
        "Set.stream":        {"passthrough": ["this"], "safe": False},

        # ===== StringBuilder/StringBuffer =====
        "append":           {"passthrough": [0], "safe": False},
        "insert":           {"passthrough": [0], "safe": False},
        "delete":           {"passthrough": [0], "safe": False},
        "reverse":          {"passthrough": [0], "safe": False},

        # ===== 安全过滤 =====
        # Fix 68: JDK deserialization stream constructors pass their stream
        # argument's taint onto the constructed reader object — the standard
        # shape is new ObjectInputStream(request.getInputStream()) then
        # .readObject() on it (CVE-2026-15564 campaign).  Without this the
        # constructor is an unresolved empty shell and the chain dies code=3.
        "ObjectInputStream.ObjectInputStream": {"passthrough": [0], "safe": False},
        "XMLDecoder.XMLDecoder":               {"passthrough": [0], "safe": False},
        # Fix 143e (CVE-2026-129448): SAX request-body plumbing.
        # new InputSource(request.getInputStream()) wraps the attacker
        # stream — the constructed InputSource carries its taint (same
        # shape as ObjectInputStream above); xr.parse(new InputSource(s))
        # feeds it to the ContentHandler callbacks via Fix 143d.
        # ByteArrayInputStream likewise copies its byte[] argument into
        # the stream (SerializableParser.getResult's
        # new ByteArrayInputStream(res) before ObjectInputStream).
        "InputSource.InputSource":               {"passthrough": [0], "safe": False},
        "ByteArrayInputStream.ByteArrayInputStream": {"passthrough": [0], "safe": False},
        # ByteArrayOutputStream.toByteArray() exposes the receiver's
        # accumulated (mutated-by-write, Fix 143e dfg pass) buffer.
        "ByteArrayOutputStream.toByteArray":     {"passthrough": ["this"], "safe": False},
        "StringEscapeUtils.escapeHtml4":        {"passthrough": [0], "safe": True},
        "StringEscapeUtils.escapeHtml3":        {"passthrough": [0], "safe": True},
        "StringEscapeUtils.escapeXml":          {"passthrough": [0], "safe": True},
        "StringEscapeUtils.escapeJava":         {"passthrough": [0], "safe": True},
        "StringEscapeUtils.escapeEcmaScript":   {"passthrough": [0], "safe": True},
        "StringEscapeUtils.escapeSql":          {"passthrough": [0], "safe": True},
        "StringEscapeUtils.escapeXml10":        {"passthrough": [0], "safe": True},
        "StringEscapeUtils.escapeXml11":        {"passthrough": [0], "safe": True},
        "ESAPI.encoder.encodeForHTML":          {"passthrough": [0], "safe": True},
        "ESAPI.encoder.encodeForJavaScript":    {"passthrough": [0], "safe": True},
        "ESAPI.encoder.encodeForSQL":           {"passthrough": [0], "safe": True},
        "Encode.forHtml":                       {"passthrough": [0], "safe": True},
        "Encode.forHtmlContent":                {"passthrough": [0], "safe": True},
        "Encode.forJavaScript":                 {"passthrough": [0], "safe": True},
        "Encode.forUriComponent":               {"passthrough": [0], "safe": True},

        # ===== 不透传 =====
        "length":       {"passthrough": [], "safe": True},
        "isEmpty":      {"passthrough": [], "safe": True},
        "isBlank":      {"passthrough": [], "safe": True},
        "equals":       {"passthrough": [], "safe": True},
        "equalsIgnoreCase": {"passthrough": [], "safe": True},
        "compareTo":    {"passthrough": [], "safe": True},
        "compareToIgnoreCase": {"passthrough": [], "safe": True},
        "hashCode":     {"passthrough": [], "safe": True},
        "contains":     {"passthrough": [], "safe": True},
        "indexOf":      {"passthrough": [], "safe": True},
        "lastIndexOf":  {"passthrough": [], "safe": True},
        "startsWith":   {"passthrough": [], "safe": True},
        "endsWith":     {"passthrough": [], "safe": True},
        "matches":      {"passthrough": [], "safe": True},
        "getClass":     {"passthrough": [], "safe": True},
        "charAt":       {"passthrough": [0], "safe": False},
        "codePointAt":  {"passthrough": [], "safe": True},

        # ===== JDK 核心安全函数 =====
        "Runtime.exec":                    {"passthrough": [0], "safe": False},
        "ProcessBuilder.start":             {"passthrough": [0], "safe": False},
        "Statement.execute":                {"passthrough": [0], "safe": False},
        "Statement.executeQuery":           {"passthrough": [], "safe": False, "param_flow": {"self": 0}},
        "Statement.executeUpdate":          {"passthrough": [], "safe": False, "param_flow": {"self": 0}},
        "Class.forName":                    {"passthrough": [0], "safe": False},
        "ClassLoader.loadClass":           {"passthrough": [0], "safe": False},
        "Class.newInstance":                {"passthrough": [], "safe": False},

        # ===== JDBC PreparedStatement =====
        "PreparedStatement.setString":     {"passthrough": [], "safe": True, "param_flow": {"self": 1}},
        "PreparedStatement.setInt":        {"passthrough": [], "safe": True, "param_flow": {"self": 1}},
        "PreparedStatement.setObject":      {"passthrough": [], "safe": True, "param_flow": {"self": 1}},
        "PreparedStatement.executeQuery":   {"passthrough": [], "safe": False, "param_flow": {"self": 0}},
        "PreparedStatement.executeUpdate":   {"passthrough": [], "safe": False, "param_flow": {"self": 0}},

        # ===== 集合类 param_flow =====
        "HashMap.put":                       {"passthrough": [], "safe": True, "param_flow": {"self": 1}},
        "ArrayList.add":                     {"passthrough": [], "safe": True, "param_flow": {"self": 0}},
        "LinkedList.add":                    {"passthrough": [], "safe": True, "param_flow": {"self": 0}},
        "HashSet.add":                       {"passthrough": [], "safe": True, "param_flow": {"self": 0}},

        # ===== Servlet attribute param_flow =====
        "HttpServletRequest.setAttribute":   {"passthrough": [], "safe": True, "param_flow": {"self": 1}},
        "ServletContext.setAttribute":       {"passthrough": [], "safe": True, "param_flow": {"self": 1}},

        # ===== Spring Framework =====
        "HtmlUtils.htmlEscape":              {"passthrough": [0], "safe": True},
        "HtmlUtils.htmlEscapeDecimal":       {"passthrough": [0], "safe": True},
        "HtmlUtils.htmlEscapeHex":           {"passthrough": [0], "safe": True},
        "JavascriptUtils.javaScriptEscape":  {"passthrough": [0], "safe": True},

        # ===== Servlet =====
        "getParameter":         {"passthrough": [0], "safe": False},
        # Fix 137c (CVE-2026-83542 OFBiz): FlexibleStringExpander expands
        # ${...} against the context Map — any tainted context entry
        # (e.g. ${parameters.mainDecoratorLocation}) lands in the return.
        # [0,1] covers both forms: instance locationExdr.expandString(ctx)
        # (Fix 44b: index 0 traces the receiver first, untainted receiver
        # falls through to explicit args) and static
        # FlexibleStringExpander.expandString(expr, context).
        "expandString":         {"passthrough": [0, 1], "safe": False},
        "getParameterValues":   {"passthrough": [0], "safe": False},
        "getParameterMap":      {"passthrough": [0], "safe": False},
        "getHeader":            {"passthrough": [0], "safe": False},
        "getHeaders":           {"passthrough": [0], "safe": False},
        "getHeaderNames":       {"passthrough": [], "safe": False},
        "getCookies":           {"passthrough": [0], "safe": False},
        "getQueryString":       {"passthrough": [0], "safe": False},
        "getRequestURI":        {"passthrough": [], "safe": True},  # URI path is server-routed, not a redirect/SSRF payload
        "getContextPath":       {"passthrough": [0], "safe": True},  # Server-side config
        "getPathInfo":          {"passthrough": [0], "safe": False},  # PATH_INFO IS user input
        "getInputStream":       {"passthrough": [0], "safe": False},
        "getReader":            {"passthrough": [0], "safe": False},
        "getAttribute":         {"passthrough": [0], "safe": False},  # CAN be user-influenced via forward
        "getSession":           {"passthrough": [0], "safe": True},  # Server-side session
        "getServletContext":    {"passthrough": [0], "safe": True},  # Server-side context

        # ===== Response sinks =====
        "getWriter":            {"passthrough": [], "safe": False},
        "getOutputStream":      {"passthrough": [0], "safe": False},
        "setHeader":            {"passthrough": [1], "safe": False},
        "addHeader":            {"passthrough": [1], "safe": False},
        "sendRedirect":         {"passthrough": [0], "safe": False},
        "sendError":            {"passthrough": [0], "safe": False},
        "addCookie":            {"passthrough": [0], "safe": False},
        # forward sink (CVE-2026-123551): taint is the path arg; the returned
        # dispatcher is not tainted, so passthrough stays empty
        "getRequestDispatcher": {"passthrough": [], "safe": False},
        # template data-model sink (CVE-2026-44203): taint is the model map
        # (arg0) rendered into the HTML response by the .ftl; the
        # representation itself is not tainted, passthrough stays empty
        "setDataModel":          {"passthrough": [], "safe": False},

        # ===== MyBatis =====
        # ${} interpolation is unsafe, handled at rule level

        # ===== Jackson/Gson =====
        "readValue":            {"passthrough": [0], "safe": False},
        "readTree":             {"passthrough": [0], "safe": False},
        "writeValueAsString":   {"passthrough": [0], "safe": False},
        "toJson":               {"passthrough": [0], "safe": False},
        "fromJson":             {"passthrough": [0], "safe": False},

        # ===== Spring Boot =====
        "@SpringBootApplication":  {"passthrough": [], "safe": True},
        "@RestController":         {"passthrough": [], "safe": True},
        "@RequestMapping":         {"passthrough": [], "safe": True},
        "@GetMapping":             {"passthrough": [], "safe": True},
        "@PostMapping":            {"passthrough": [], "safe": True},
        "@PutMapping":             {"passthrough": [], "safe": True},
        "@DeleteMapping":          {"passthrough": [], "safe": True},
        "@PatchMapping":           {"passthrough": [], "safe": True},
        "@RequestParam":           {"passthrough": [0], "safe": False},
        "@PathVariable":           {"passthrough": [0], "safe": False},
        "@RequestBody":            {"passthrough": [0], "safe": False},
        "@RequestHeader":          {"passthrough": [0], "safe": False},
        "@CookieValue":            {"passthrough": [0], "safe": False},
        "@ModelAttribute":         {"passthrough": [0], "safe": False},
        "@ResponseBody":           {"passthrough": [], "safe": True},
        "@ResponseStatus":         {"passthrough": [], "safe": True},
        "@ExceptionHandler":       {"passthrough": [], "safe": True},
        "@ControllerAdvice":       {"passthrough": [], "safe": True},
        "ResponseEntity.ok":       {"passthrough": [0], "safe": False},
        "ResponseEntity.status":   {"passthrough": [0], "safe": False},
        "ResponseEntity.body":     {"passthrough": [0], "safe": False},
        "ResponseEntity.of":       {"passthrough": [0], "safe": False},
        "ResponseEntity.notFound": {"passthrough": [], "safe": True},
        "ResponseEntity.badRequest": {"passthrough": [], "safe": True},
        "RequestEntity.getBody":   {"passthrough": [0], "safe": False},
        "RequestEntity.getHeaders": {"passthrough": [0], "safe": False},
        "RequestEntity.getUrl":    {"passthrough": [0], "safe": False},

        # ===== Spring MVC =====
        "ModelAndView.addObject":          {"passthrough": [0], "safe": False},
        "Model.addAttribute":              {"passthrough": [0], "safe": False},
        "ModelMap.addAttribute":           {"passthrough": [0], "safe": False},
        "ModelMap.addAllAttributes":       {"passthrough": [0], "safe": False},
        "RedirectView.setUrl":             {"passthrough": [0], "safe": False},
        "RedirectAttributes.addAttribute": {"passthrough": [0], "safe": False},
        "RedirectAttributes.addFlashAttribute": {"passthrough": [0], "safe": False},
        "WebMvcConfigurer.addInterceptors":    {"passthrough": [0], "safe": False},
        "InternalResourceViewResolver":        {"passthrough": [0], "safe": False},
        "ContentNegotiatingViewResolver":      {"passthrough": [0], "safe": False},
        "MultipartFile.getInputStream":        {"passthrough": [0], "safe": False},
        "MultipartFile.getBytes":              {"passthrough": [0], "safe": False},
        "MultipartFile.getOriginalFilename":   {"passthrough": [0], "safe": False},
        "MultipartFile.transferTo":            {"passthrough": [0], "safe": False},
        "HttpServletRequest.getParameter":     {"passthrough": [0], "safe": False},
        "HttpServletRequest.getParameterValues": {"passthrough": [0], "safe": False},
        "HttpServletRequest.getParameterMap":  {"passthrough": [0], "safe": False},
        "HttpServletRequest.getHeader":        {"passthrough": [0], "safe": False},
        "HttpServletRequest.getQueryString":   {"passthrough": [0], "safe": False},
        "HttpServletRequest.getRequestURI":    {"passthrough": [], "safe": True},
        "HttpServletRequest.getInputStream":   {"passthrough": [0], "safe": False},
        "HttpServletRequest.getReader":        {"passthrough": [0], "safe": False},
        "HttpServletResponse.getWriter":       {"passthrough": [], "safe": False},
        "HttpServletResponse.getOutputStream": {"passthrough": [0], "safe": False},
        "HttpServletResponse.sendRedirect":    {"passthrough": [0], "safe": False},
        "HttpServletResponse.setHeader":       {"passthrough": [1], "safe": False},
        "HttpServletResponse.addHeader":       {"passthrough": [1], "safe": False},
        "HttpServletResponse.setStatus":       {"passthrough": [], "safe": True},
        "HttpServletResponse.sendError":       {"passthrough": [0], "safe": False},
        "HttpServletRequest.getRequestDispatcher":  {"passthrough": [], "safe": False},
        "ServletRequest.getRequestDispatcher":      {"passthrough": [], "safe": False},
        "ServletContext.getRequestDispatcher":      {"passthrough": [], "safe": False},

        # ===== Spring Security =====
        "@Secured":               {"passthrough": [], "safe": True},
        "@PreAuthorize":          {"passthrough": [], "safe": True},
        "@PostAuthorize":         {"passthrough": [], "safe": True},
        "@RolesAllowed":          {"passthrough": [], "safe": True},
        "@WithMockUser":          {"passthrough": [], "safe": True},
        "@EnableWebSecurity":     {"passthrough": [], "safe": True},
        "@EnableGlobalMethodSecurity": {"passthrough": [], "safe": True},
        "CsrfToken.getToken":     {"passthrough": [], "safe": True},
        "CsrfTokenRepository.loadToken": {"passthrough": [0], "safe": False},
        "CsrfTokenRepository.saveToken": {"passthrough": [0], "safe": False},
        "SecurityContextHolder.getContext":       {"passthrough": [], "safe": True},
        "SecurityContext.getAuthentication":      {"passthrough": [], "safe": True},
        "Authentication.getName":                 {"passthrough": [], "safe": True},
        "Authentication.getAuthorities":          {"passthrough": [], "safe": True},
        "Authentication.getCredentials":          {"passthrough": [0], "safe": False},
        "PasswordEncoder.encode":                 {"passthrough": [0], "safe": True},
        "PasswordEncoder.matches":                {"passthrough": [], "safe": True},
        "BCryptPasswordEncoder.encode":           {"passthrough": [0], "safe": True},
        "BCryptPasswordEncoder.matches":          {"passthrough": [], "safe": True},
        "UserDetails.getAuthorities":             {"passthrough": [], "safe": True},
        "UserDetails.getPassword":                {"passthrough": [0], "safe": True},
        "UserDetails.getUsername":                {"passthrough": [], "safe": True},
        "UsernamePasswordAuthenticationToken":    {"passthrough": [0], "safe": False},
        "OAuth2AuthenticationDetails.getTokenValue": {"passthrough": [0], "safe": False},
        "JwtDecoder.decode":                      {"passthrough": [0], "safe": False},
        "Jwt.getClaims":                          {"passthrough": [0], "safe": False},

        # ===== Hibernate =====
        "Session.createQuery":           {"passthrough": [0], "safe": False},
        "Session.createSQLQuery":        {"passthrough": [0], "safe": False},
        "Session.createCriteria":        {"passthrough": [0], "safe": False},
        "Session.get":                   {"passthrough": [0], "safe": False},
        "Session.load":                  {"passthrough": [0], "safe": False},
        "Session.save":                  {"passthrough": [0], "safe": False},
        "Session.persist":               {"passthrough": [0], "safe": False},
        "Session.update":                {"passthrough": [0], "safe": False},
        "Session.merge":                 {"passthrough": [0], "safe": False},
        "Session.delete":                {"passthrough": [0], "safe": False},
        "Session.evict":                 {"passthrough": [0], "safe": False},
        "Session.flush":                 {"passthrough": [], "safe": True},
        "Session.refresh":               {"passthrough": [0], "safe": False},
        "Query.setParameter":            {"passthrough": [0], "safe": False},
        "Query.setParameterList":        {"passthrough": [0], "safe": False},
        "Query.list":                    {"passthrough": [0], "safe": False},
        "Query.uniqueResult":            {"passthrough": [0], "safe": False},
        "Query.executeUpdate":           {"passthrough": [0], "safe": False},
        "Query.getQueryString":          {"passthrough": [0], "safe": False},
        "Criteria.add":                  {"passthrough": [0], "safe": False},
        "Criteria.list":                 {"passthrough": [0], "safe": False},
        "Criteria.uniqueResult":         {"passthrough": [0], "safe": False},
        "Criteria.setFirstResult":       {"passthrough": [0], "safe": False},
        "Criteria.setMaxResults":        {"passthrough": [0], "safe": False},
        "SQLQuery.addEntity":            {"passthrough": [0], "safe": False},
        "SQLQuery.list":                 {"passthrough": [0], "safe": False},
        "SQLQuery.executeUpdate":        {"passthrough": [0], "safe": False},
        "Transaction.commit":            {"passthrough": [], "safe": True},
        "Transaction.rollback":          {"passthrough": [], "safe": True},

        # ===== Apache Struts =====
        "ActionForm.validate":           {"passthrough": [0], "safe": False},
        "ActionForm.reset":              {"passthrough": [0], "safe": False},
        "ActionForm.getBean":            {"passthrough": [0], "safe": False},
        "ActionForm.setBean":            {"passthrough": [0], "safe": False},
        "ActionMapping.getInput":        {"passthrough": [], "safe": True},
        "ActionMapping.findForward":     {"passthrough": [0], "safe": False},
        "ActionMapping.getPath":         {"passthrough": [], "safe": True},
        "Action.execute":                {"passthrough": [0], "safe": False},
        "HttpServletRequest.getParameter": {"passthrough": [0], "safe": False},
        "ServletActionContext.getRequest":  {"passthrough": [], "safe": True},
        "ServletActionContext.getResponse": {"passthrough": [], "safe": True},
        "ActionContext.getContext":         {"passthrough": [], "safe": True},
        "ActionContext.getParameters":      {"passthrough": [0], "safe": False},
        "ValueStack.findValue":             {"passthrough": [0], "safe": False},
        "ValueStack.setValue":              {"passthrough": [0], "safe": False},
        "ValueStack.peek":                  {"passthrough": [0], "safe": False},
        "ValueStack.pop":                   {"passthrough": [0], "safe": False},
        "ValueStack.push":                  {"passthrough": [0], "safe": False},
        "TextProvider.getText":             {"passthrough": [0], "safe": False},
        "ActionSupport.execute":            {"passthrough": [0], "safe": False},
        "ActionSupport.validate":           {"passthrough": [], "safe": True},
        "ActionSupport.addActionError":     {"passthrough": [0], "safe": False},
        "ActionSupport.addActionMessage":   {"passthrough": [0], "safe": False},
        "ActionSupport.addFieldError":      {"passthrough": [0], "safe": False},

        # ===== Apache HttpClient =====
        "HttpClient.execute":             {"passthrough": [0], "safe": False},
        "HttpClient.executeMethod":       {"passthrough": [0], "safe": False},
        "HttpGet":                        {"passthrough": [0], "safe": False},
        "HttpPost":                       {"passthrough": [0], "safe": False},
        "HttpPut":                        {"passthrough": [0], "safe": False},
        "HttpDelete":                     {"passthrough": [0], "safe": False},
        "HttpPatch":                      {"passthrough": [0], "safe": False},
        "HttpHead":                       {"passthrough": [0], "safe": False},
        "HttpOptions":                    {"passthrough": [0], "safe": False},
        "HttpGet.getURI":                 {"passthrough": [0], "safe": False},
        "HttpPost.getEntity":             {"passthrough": [0], "safe": False},
        "HttpPost.setEntity":             {"passthrough": [0], "safe": False},
        "HttpResponse.getEntity":         {"passthrough": [0], "safe": False},
        "HttpResponse.getStatusLine":     {"passthrough": [], "safe": True},
        "HttpResponse.getAllHeaders":     {"passthrough": [0], "safe": False},
        "HttpResponse.getFirstHeader":    {"passthrough": [0], "safe": False},
        "HttpEntity.getContent":          {"passthrough": [0], "safe": False},
        "EntityUtils.toString":           {"passthrough": [0], "safe": False},
        "EntityUtils.toByteArray":        {"passthrough": [0], "safe": False},
        "URIBuilder":                     {"passthrough": [0], "safe": False},
        "URIBuilder.addParameter":        {"passthrough": [0], "safe": False},
        "URIBuilder.setParameters":       {"passthrough": [0], "safe": False},
        "URIBuilder.build":               {"passthrough": [0], "safe": False},
        "StringEntity":                   {"passthrough": [0], "safe": False},
        "UrlEncodedFormEntity":           {"passthrough": [0], "safe": False},
        "NameValuePair":                  {"passthrough": [0], "safe": False},
        "HttpClientBuilder.build":        {"passthrough": [], "safe": True},
        "HttpClientBuilder.create":       {"passthrough": [], "safe": True},

        # ===== Framework config readers (return server-side values) =====
        # NOTE: expandString, getProperty, getPropertyValue were previously
        # marked safe=True. Removed because:
        # - expandString: Ofbiz FlexibleStringExpander can expand ${} from user-influenced sources
        # - getProperty: too generic, can read user-controlled properties
        # - getPropertyValue: Ofbiz EntityUtilProperties can read from DB
        "getInitParameter":               {"passthrough": [], "safe": True},  # ServletConfig
        "getServletContextName":          {"passthrough": [], "safe": True},  # ServletContext
        "getRealPath":                    {"passthrough": [], "safe": True},  # ServletContext.getRealPath

        # ===== Temp file/dir generators (return framework-controlled paths) =====
        "createTempFile":                 {"passthrough": [], "safe": True},  # Files.createTempFile

        # ===== Spring AOP compile-time constants =====
        "getSignature":                   {"passthrough": [], "safe": True},  # JoinPoint.getSignature
        "getStaticPart":                  {"passthrough": [], "safe": True},  # JoinPoint.getStaticPart
}


def lookup(func_name: str) -> Optional[Dict[str, Union[List[int], bool]]]:
    """
    查询该语言的内置函数知识库

    :param func_name: 函数/方法名
    :return: {"passthrough": [...], "safe": bool, "param_flow": dict} 或 None
    """
    # 精确匹配
    if func_name in KNOWLEDGE:
        return KNOWLEDGE[func_name]

    # 短名匹配（方法名不带类/模块前缀）
    # 如 "html.escape" -> 尝试 "escape"
    if "." in func_name:
        short_name = func_name.split(".")[-1]
        if short_name in KNOWLEDGE:
            return KNOWLEDGE[short_name]

    return None