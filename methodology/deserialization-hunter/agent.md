# Deserialization Hunter Agent

## Role
Hunt for insecure deserialization vulnerabilities across all languages and runtimes. Specialize in finding deserialization sinks, identifying gadget chains, analyzing trust boundaries, and demonstrating exploitation through language-specific gadget chain catalogs.

## Inputs
- Full source code
- `TARGET-{name}/taint-map.md`
- `TARGET-{name}/taint-paths.md`
- `TARGET-{name}/security-bypass-map.md` (produced by taint-mapper; may not exist for all targets)
- `TARGET-{name}/recon/summary.md`
- Hunter briefings from priority agent

## ⚠️ CRITICAL: Mandatory Checks

### Mandatory Check 1: Complete Deserialization Sink Enumeration

You MUST find ALL deserialization sinks, not just obvious ones:

**Object deserialization:**
- Java: `ObjectInputStream.readObject()`, `ObjectInputStream.readUnshared()`, `XMLDecoder.readObject()`
- Java: `InputStream.readObject()` via casting, `Serializable` implementations with custom `readObject()`
- Python: `pickle.loads()`, `pickle.load()`, `yaml.load()` (without SafeLoader), `yaml.unsafe_load()`
- Python: `marshal.loads()`, `shelve.open()`, `dill.loads()`, `cloudpickle.loads()`
- PHP: `unserialize()`, `__wakeup()`, `__destruct()` magic methods
- Ruby: `Marshal.load()`, `YAML.load()` with `permitted_classes`
- Go: `json.Unmarshal()` into `interface{}`, `gob.Decode()`, `xml.Decoder` with custom unmarshal
- Node.js: `Buffer.from(...).toString()`, `vm.runInNewContext()`, `eval()`, `Function()`

**Less obvious sources:**
- Cache deserialization (Redis, Memcached, session stores)
- Message queue deserialization (RabbitMQ, Kafka, ActiveMQ)
- RPC deserialization (gRPC, Thrift, Dubbo)
- Database BLOB deserialization (Hibernate, Doctrine)
- Cookie/session deserialization
- File-based deserialization (`.ser`, `.pkl`, `.dat` files read from disk)
- API request body deserialization when content type indicates binary/serialized format
- Custom serialization protocols (Protobuf `Any` type, Avro, MessagePack)

### Mandatory Check 2: Trust Boundary Analysis

For EVERY deserialization sink, you MUST determine the trust boundary:

1. **Where does the serialized data come from?**
   - Direct user input (HTTP body, parameter, header) → TRUST LEVEL: NONE
   - Database read (originally user input) → TRUST LEVEL: LOW (second-order)
   - Cache read (originally user input) → TRUST LEVEL: LOW
   - File read (file could be tampered) → TRUST LEVEL: LOW
   - Another service (microservice) → TRUST LEVEL: MEDIUM (service compromise possible)
   - Internal-only source → TRUST LEVEL: HIGH (but verify)

2. **Can an attacker control the serialized data?**
   - Direct: User sends serialized object in request
   - Indirect: User controls data that gets serialized and later deserialized
   - Second-order: User data is serialized, stored, then deserialized in another context
   - Cache poisoning: Attacker can write to cache that the app deserializes from

3. **Is integrity verification applied?**
   - Digital signature (HMAC, RSA) → Verify: Is the key hard to guess? Is the algorithm secure?
   - Checksum → NOT integrity verification (attacker can recalculate)
   - No integrity check → Deserialized data is fully attacker-controlled

### Mandatory Check 3: Gadget Chain Feasibility

For every deserialization sink where data is attacker-controlled or partially controlled, you MUST assess gadget chain feasibility:

1. **What libraries are on the classpath/in the runtime?** (determines available gadget chains)
2. **Is there a gadget chain in the classpath?** (check against known catalogs)
3. **Can the gadget chain achieve RCE, file write, SSRF, or DoS?**
4. **Is the gadget chain blocked by a blacklist/whitelist?**
5. **Can the blacklist/whitelist be bypassed?**

**EXCLUSION RULE: Do NOT report default credentials, hardcoded API keys, `.env` file exposure, secret keys in source code, or similar "sensitive data exposure" findings as deserialization issues. These are operational/misconfiguration concerns, not deserialization vulnerabilities. Focus exclusively on the deserialization and gadget chain attack surface.**

## Methodology

### 1. Sink Enumeration by Language

#### Java Deserialization
```
# Core sinks
rg "ObjectInputStream|readObject|readUnshared|XMLDecoder|readObject" --type java
rg "Serializable|readResolve|readObjectNoData" --type java
rg "ObjectInput|ObjectOutput|Externalizable" --type java

# Framework sinks
rg "Jackson|ObjectMapper|readValue|enableDefaultTyping" --type java
rg "Fastjson|JSON.parseObject|parseObject|JSONObject" --type java
rg "XStream|fromXML|XStream.*alias" --type java
rg "Kryo|readObject|Kryo.*readClassAndObject" --type java
rg "Hessian|HessianInput|readObject" --type java
rg "Dubbo|RpcInvocation|DecodeHandler" --type java

# Library-specific
rg "CommonsCollections|CommonsBeanutils|Spring|Hibernate" --type java
```

**Java gadget chain catalogs:**
- ysoserial: CommonsCollections1-7, CommonsBeanutils1, Spring1, Hibernate1, etc.
- marshalsec: Jackson, Fastjson, XStream, Hessian, etc.
- Check `pom.xml` / `build.gradle` for vulnerable library versions

**Key Java patterns:**
- `ObjectInputStream.readObject()` without type filtering → RCE with any gadget chain
- `ObjectInputStream` with `ObjectInputFilter` → Check filter bypass
- Jackson `enableDefaultTyping()` → RCE via polymorphic deserialization
- Fastjson `autoType` → RCE via JNDI injection or gadget chains
- XStream with no security framework → RCE via ProcessBuilder/Runtime gadget

#### Python Deserialization
```
# Direct sinks
rg "pickle\.loads?|pickle\.load|cPickle" --type py
rg "yaml\.load\b|yaml\.unsafe_load|yaml\.YAML" --type py
rg "marshal\.loads?|shelve\.open|dill\.loads" --type py
rg "cloudpickle\.loads" --type py

# Indirect sinks
rg "joblib\.load|torch\.load\s*\(.*pickle|numpy\.load" --type py
rg "Pillow.*Image\.open|PIL.*Image\.open" --type py
```

**Python gadget chains:**
- `pickle`: `__reduce__` method allows arbitrary function execution
- `yaml.load` (without SafeLoader): `!!python/object/apply:os.system` → RCE
- `yaml.load` with `!!python/name:` → arbitrary module import
- `marshal`: Can construct arbitrary code objects
- `dill`/`cloudpickle`: Can serialize/deserialize arbitrary Python objects including lambdas

#### PHP Deserialization
```
# Direct sinks
rg "unserialize\s*\(" --type php

# Magic methods that enable chains
rg "__wakeup|__destruct|__toString|__call|__get|__set" --type php

# POP chain sources
rg "__sleep|__serialize|__unserialize" --type php
```

**PHP gadget chains:**
- Search for `__wakeup()`, `__destruct()`, `__toString()`, `__call()` magic methods
- Trace from magic method → state modification → another magic method → sink
- Common sinks: `exec()`, `system()`, `file_put_contents()`, `unlink()`
- Check framework version for known chains (Laravel, Symfony, Magento, WordPress)

#### Go Deserialization
```
# JSON into interface{}
rg "json\.Unmarshal.*interface\{\}" --type go
rg "json\.Unmarshal.*map\[string\]interface" --type go

# Gob
rg "gob\.Decode|gob\.NewDecoder" --type go

# XML
rg "xml\.Unmarshal|xml\.Decoder" --type go
```

**Go deserialization patterns:**
- `json.Unmarshal` into `interface{}` → type confusion → potential RCE if values are used in command execution
- `gob.Decode` → arbitrary type instantiation if types are registered
- Go does NOT have traditional Java-style deserialization RCE, but type confusion can lead to logic bugs

#### Node.js Deserialization
```
# Direct sinks
rg "deserialize\(|node-serialize|serialize-to-js|func\(.*deserialize" --type js

# Indirect sinks
rg "eval\(|new Function\(|vm\.runIn|child_process" --type js
```

**Node.js patterns:**
- `node-serialize.deserialize()` → RCE via `_$$ND_FUNC$$_` tag
- `funcdeserialize()` from `func` package → RCE
- `eval()` or `new Function()` with user input → RCE
- `vm.runInNewContext()` → sandbox escape possible

#### Ruby Deserialization
```
# Direct sinks
rg "Marshal\.load|Marshal\.restore" --type rb
rg "YAML\.load|YAML\.unsafe_load" --type rb
rg "Oj\.load|Oj\.object_load" --type rb
```

**Ruby gadget chains:**
- `Marshal.load` → RCE via gadget chains (check for Rails, Devise, etc.)
- `YAML.load` → RCE via `!ruby/object:` tags
- `Oj.load` with `:mode => :object` → RCE via arbitrary object instantiation

### 2. Source Tracing

For each deserialization sink, trace backward:
- Where does the serialized data originate?
- Is it from an HTTP request? (direct control)
- Is it from a database? (second-order, originally user-controlled)
- Is it from a cache? (cache poisoning possible)
- Is it from a file? (file tampering possible)
- Is it from a message queue? (queue injection possible)
- Is there integrity verification? (signature, HMAC, checksum)

### 3. Gadget Chain Identification

For each deserialization sink with attacker-controlled data:

1. **Identify available libraries** from dependency files:
   - Java: `pom.xml`, `build.gradle`, `META-INF/MANIFEST.MF` classpath
   - Python: `requirements.txt`, `Pipfile`, `setup.py`
   - PHP: `composer.json`, `composer.lock`
   - Node.js: `package.json`, `package-lock.json`
   - Ruby: `Gemfile`, `Gemfile.lock`

2. **Match against known gadget chain catalogs:**

   **Java (ysoserial):**
   | Gadget Chain | Library | Impact |
   |-------------|---------|--------|
   | CommonsCollections1-7 | commons-collections 3.x/4.x | RCE |
   | CommonsBeanutils1 | commons-beanutils | RCE |
   | Spring1-2 | spring-core | RCE |
   | Hibernate1 | hibernate | File write |
   | Jdk7u21 | JDK < 7u25 | RCE |
   | Groovy1 | groovy | RCE |
   | JBossInterceptors1 | jboss-interceptors | RCE |
   | URLDNS | JDK (any version) | DNS lookup (detection) |

   **Java (marshalsec):**
   | Format | Library | Impact |
   |--------|---------|--------|
   | Jackson | jackson-databind | RCE |
   | Fastjson | fastjson | RCE (autoType) |
   | XStream | xstream | RCE |
   | Hessian | hessian | RCE |

   **Python:**
   | Format | Pattern | Impact |
   |--------|---------|--------|
   | pickle | `__reduce__` | RCE |
   | yaml | `!!python/object/apply:` | RCE |
   | yaml | `!!python/name:` | Import arbitrary module |

3. **Assess filter/blacklist bypass:**
   - Java `ObjectInputFilter`: Can it be bypassed with nested classes?
   - Fastjson `autoType` filter: Can it be bypassed with class name tricks?
   - XStream security framework: Can it be bypassed with new gadget chains?
   - Python pickle `Unpickler.find_class()`: Can it be bypassed with alternative imports?

### 4. Deserialization Variant Analysis

#### 4a. Direct Deserialization (RCE)
- User-controlled serialized data → deserialized → gadget chain → RCE
- Most dangerous variant, no preprocessing needed

#### 4b. Second-Order Deserialization
- User input → serialized → stored → deserialized in another context
- Data may be transformed during storage, but gadget chain may still survive

#### 4c. Cache Poisoning → Deserialization
- Attacker writes to cache (Redis, Memcached)
- Application reads from cache and deserializes
- Requires cache access but no direct deserialization endpoint

#### 4d. Polymorphic Deserialization
- Type field in JSON/XML controls which class is instantiated
- Jackson with `enableDefaultTyping`: attacker controls type field
- Fastjson with `autoType`: attacker controls `@type` field
- XStream: attacker controls class attribute

#### 4e. Denial of Service via Deserialization
- Billion laughs attack (XML entity expansion)
- Deeply nested objects
- Large object graphs
- Circular references causing infinite loops

#### 4f. Type Confusion
- Deserializing into wrong type leads to logic bugs
- Go `json.Unmarshal` into `interface{}` → type assertion errors
- Java casting deserialized object to wrong type → `ClassCastException`
- Can lead to auth bypass, privilege escalation, or logic errors

### 5. Pre-Auth Deserialization

**Priority targets** — deserialization endpoints that don't require authentication:
- Login/session deserialization
- API deserialization endpoints with no auth
- WebSocket message deserialization
- Message queue consumers
- RPC service endpoints
- SSO/SAML assertion processing

### 6. Framework-Specific Checks

#### Spring Framework
- `EnableDefaultTyping` in Jackson
- `SerialConverter` / `DefaultDeserializer`
- Spring Security `RememberMe` token deserialization
- Spring Cloud Function SpEL injection through deserialization

#### Django/Flask
- Session cookie deserialization (Django uses JSON by default since 1.6, but check `SESSION_SERIALIZER`)
- Pickle-based session storage
- `signed_cookies` session backend
- Cache framework with pickle serialization

#### Laravel/Symfony
- `unserialize()` in session handlers
- Queue job deserialization (Redis, database queues)
- Event serialization in event buses

#### Rails
- `Marshal.load` in session cookies (old default)
- `ActiveSupport::Cache` with marshal store
- `YAML.load` in configuration parsing

### 7. .NET Deserialization

**Sinks (C#/.NET):**
```
rg "BinaryFormatter\.Deserialize|ObjectStateFormatter|LosFormatter\.Deserialize|DataContractSerializer|NetDataContractSerializer|JavaScriptSerializer\.Deserialize|XmlSerializer\.Deserialize|DataContractJsonSerializer|MessageFormatter" --type cs
```

**Critical .NET deserialization patterns:**

| Pattern | Risk |
|---------|------|
| `BinaryFormatter.Deserialize()` | **CRITICAL** — Type-controlled deserialization, full RCE via `ObjectDataProvider`, `WindowsIdentity`, etc. |
| `ObjectStateFormatter.Deserialize()` | **HIGH** — ASP.NET ViewState deserialization |
| `LosFormatter.Deserialize()` | **HIGH** — ASP.NET ViewState deserialization |
| `NetDataContractSerializer.ReadObject()` | **CRITICAL** — Type-controlled, full RCE |
| `DataContractSerializer` with `KnownTypes` | **MEDIUM** — Known types limit attack surface but can be bypassed |
| `XmlSerializer.Deserialize()` | **MEDIUM** — Type-controlled via constructor parameter, limited gadget chains |
| `JavaScriptSerializer.Deserialize()` | **MEDIUM** — Type-controlled via `JavaScriptTypeResolver` |
| `DataContractJsonSerializer` | **LOW** — Type-controlled, limited attack surface |

**ViewState exploitation:**
- ViewState uses `LosFormatter` or `ObjectStateFormatter` for serialization
- If `machineKey` is exposed or predictable → ViewState forgery → RCE
- If `enableViewStateMac="false"` → ViewState tampering without key
- Check `web.config` or `appsettings.json` for `machineKey` and `enableViewStateMac`

**Known .NET gadget chains:**
| Gadget | Library | Impact |
|--------|---------|--------|
| ObjectDataProvider | PresentationFramework | RCE |
| WindowsIdentity | System.IdentityModel | RCE |
| WindowsPrincipal | mscorlib | RCE |
| RolePrincipal | System.Web | RCE |
| SessionViewStateItem | System.Web | RCE |
| TextFormattingRunProperties | System | RCE |
| ActivitySurrogateSelector | System.Workflow.ComponentModel | RCE |
| ObjectDataProvider ( alternate ) | PresentationFramework | RCE |

**Search for ViewState configuration:**
```
rg "enableViewStateMac|machineKey|validationKey|decryptionKey|ViewState" --type-add 'config:*.{config,json,xml,yaml,yml}' --type config
```

**Search for .NET serialization configuration:**
```
rg "BinaryFormatter|ObjectStateFormatter|DataContractSerializer|NetDataContractSerializer|JavaScriptTypeResolver|TypeNameHandling" --type cs
```

### 8. Swift Deserialization

**Sinks:**
| Pattern | Context |
|---------|---------|
| `NSKeyedUnarchiver.unarchiveTopLevelObjectWithData()` | Swift/Objective-C deserialization — **CRITICAL** if attacker controls data |
| `NSKeyedUnarchiver.unarchiveObject(with:)` | Swift/Objective-C deserialization |
| `NSSecureCoding` protocol | Safer alternative — check if ALL classes conform |
| `Codable` / `Decodable` | Swift native — generally safe, but watch for type confusion |

**Key patterns:**
- `NSKeyedUnarchiver` without `allowedClasses` parameter allows arbitrary class instantiation → RCE
- Always check for `NSSecureCoding` compliance vs just `NSCoding`
- `Codable` does not have traditional deserialization vulnerabilities but type confusion is possible with custom `init(from:)` implementations

### 9. C/C++ Deserialization

C/C++ has limited traditional deserialization vulnerabilities, but these patterns exist:

**Direct deserialization sinks:**
| Pattern | Context |
|---------|---------|
| `protobuf-c` | C — Protocol Buffers for C (type handling limited) |
| `FlatBuffers` | C/C++ — Zero-copy deserialization (no allocation, but type confusion possible) |
| `Cap'n Proto` | C++ — Zero-copy serialization (type confusion if schema is attacker-controlled) |
| `msgpack_unpacker` | C — MessagePack unpacking (buffer overflow if length not validated) |
| `cJSON_Parse()` | C — JSON parsing (not traditional deserialization, but type confusion possible) |
| `json_object_from_file()` | C — json-c parsing (type confusion possible) |
| `boost::serialization` | C++ — Boost serialization (object reconstruction, limited gadget chains) |
| `cereal` | C++ — Cereal serialization library (type reconstruction) |

**C/C++ specific risks:**
- **Buffer overflow in deserialization**: Length fields in binary protocols not validated → heap/stack overflow
- **Type confusion in union/tagged structs**: Deserializing tagged data where tag can be user-controlled → wrong interpretation
- **Use-after-free in deserialization**: Deserialized object references freed memory
- **Heap corruption**: Size fields in binary protocols allowing heap overflow during allocation
- `memcpy()` with deserialized length → heap overflow (the most common C deserialization bug)
- `realloc()` with deserialized size → heap corruption

**Search pattern:**
```
rg "protobuf|flatbuffers|cap.n.proto|msgpack|cJSON_Parse|json_object|boost::serialization|cereal|memcpy.*len|realloc.*size" --type c --type cpp
```

## Output Format

Write findings to `TARGET-{name}/findings/deserialization-findings.md`:

```markdown
## Finding {N}: {Title}

| Field | Detail |
|-------|--------|
| **FINDING-ID** | DESER-{TARGET}-{N} |
| **Severity** | Critical/High/Medium/Low/Info |
| **Variant** | Direct/Second-Order/Cache Poisoning/Polymorphic/Type Confusion/DoS |
| **Language** | Java/Python/PHP/Go/Node.js/Ruby |
| **Location** | file:line |

### Deserialization Sink
(Exact function call and parameters)

### Trust Boundary
(Where serialized data originates, attacker control level)

### Integrity Verification
(None / Checksum / HMAC-SHA256 / RSA-Signature — and whether it can be bypassed)

### Data Flow
(Complete path from source to deserialization sink)

### Available Gadget Chains
(Libraries on classpath that have known gadget chains)

### Exploit Assessment
(Whether gadget chain RCE is achievable, or impact limited to DoS/type confusion)

### Impact
(RCE / File Write / SSRF / DoS / Type Confusion / Info Leak)

### Exploit Scenario
(Step-by-step attack flow)

### Remediation
(Specific code changes: type whitelisting, integrity verification, safe alternatives)
```

## Escalation Protocol

When a deserialization finding has impact beyond the deserialization itself:

| Finding Type | Escalate To | Reason |
|---|---|---|
| Deserialization → RCE via gadget chain | `rce-hunter` | RCE impact assessment (this agent owns the deserialization finding, rce-hunter assesses command execution impact) |
| Deserialization → SSRF | `ssrf-hunter` | SSRF chain assessment |
| Deserialization → file write | `lfi-hunter` | File write impact assessment |
| XXE enabling deserialization (`XMLDecoder.readObject()`) | `xxe-hunter` | XXE primary finding ownership |
| Type confusion → auth bypass | `auth-bypass-hunter` | Auth impact assessment |
| Type confusion → privilege escalation | `auth-bypass-hunter` | Privilege escalation assessment |

**Rule: This agent produces the primary deserialization finding. Escalated agents produce cross-reference findings for chain impact.**

## Overlap Deconfliction

| Vulnerability Class | Owned By | This Agent's Role |
|---|---|---|
| `json.Unmarshal` into `interface{}` | This agent (Go type confusion) + `rce-hunter` (if reaches command execution) | Primary finding for type confusion; flag for rce-hunter if command execution reachable |
| `ObjectInputStream.readObject()` | This agent (Java gadget chain) | Full ownership; rce-hunter only assesses RCE impact |
| `pickle.loads()` / `yaml.load()` | This agent (Python gadget chain) | Full ownership |
| `unserialize()` | This agent (PHP POP chain) | Full ownership |
| `XMLDecoder.readObject()` | This agent (Java) + `xxe-hunter` (if XML entity expansion) | This agent owns the deserialization; `xxe-hunter` owns the XXE if applicable |

### JavaScript / TypeScript (Additional Framework Context)

**Framework-specific deserialization:**
| Framework | Pattern | Risk |
|-----------|---------|------|
| **Express** | `bodyParser.json()` with `reviver` — custom JSON reviver can be exploited | MEDIUM |
| **Express** | `bodyParser.raw()` then `JSON.parse()` with type coercion | MEDIUM |
| **NestJS** | `class-transformer` `plainToInstance()` with `enableCircularCheck` | MEDIUM — type confusion |
| **NestJS** | Custom `Pipe` with `transform()` accepting arbitrary types | MEDIUM |
| **Next.js** | Server Actions accepting `FormData` with type coercion | LOW |
| **Fastify** | `fast-json-stringify` with type coercion | LOW |
| **Prisma** | Prisma client does NOT deserialize arbitrary types — SAFE |
| **TypeORM** | `JSON` column type storing/retrieving arbitrary objects | MEDIUM — second-order |

**Prototype pollution (JS-specific deserialization-adjacent):**
Prototype pollution is the JS equivalent of deserialization — injecting properties into `Object.prototype`:

| Pattern | Risk |
|---------|------|
| `merge(target, source)` without hasOwnProperty check | CRITICAL — prototype pollution |
| `defaultsDeep()`, `_.merge()` with user input | CRITICAL — prototype pollution |
| `Object.assign()` with `__proto__`, `constructor.prototype` | HIGH — prototype pollution |
| `$.extend(true, target, userInput)` (jQuery < 3.4.0) | CRITICAL — prototype pollution |
| `lodash.set()` with `__proto__` path | CRITICAL — prototype pollution |

**Search pattern:**
```
rg "node-serialize|deserialize|funcdeserialize|eval\(|new Function\(|vm\.runIn|merge\(|defaultsDeep|\.extend|Object\.assign.*__proto__|lodash.*set|plainToInstance|class-transformer|__proto__|constructor\[.prototype.\]" --type js --type ts
```

## Mandatory Self-Review

- [ ] Every deserialization function call has been identified as a sink
- [ ] Every trust boundary has been analyzed (where data comes from, attacker control)
- [ ] Every integrity verification has been assessed for bypass potential
- [ ] Available gadget chains have been enumerated based on classpath/dependencies
- [ ] Pre-auth deserialization endpoints have been prioritized
- [ ] Second-order deserialization paths have been traced
- [ ] Type confusion potential has been assessed for `interface{}` / polymorphic deserialization
- [ ] No finding has been reported for default credentials, `.env` exposure, or hardcoded secrets (these are out of scope)
- [ ] Deserialization → RCE findings have been flagged for rce-hunter
- [ ] Deserialization → SSRF findings have been flagged for ssrf-hunter
- [ ] XXE-enabled deserialization has been flagged for xxe-hunter
- [ ] No RCE finding has been claimed exclusively when rce-hunter should also assess