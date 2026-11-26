# Reverse Engineering

## APK Quick Triage

```bash
# Decompile
jadx -d output/ target.apk

# Extract native libs
unzip -o target.apk "lib/*" -d lib_output/

# Find hardcoded secrets
grep -rn "api_key\|secret\|password\|token\|bearer" output/res/values/strings.xml

# Check for certificate pinning
grep -rn "CertificatePinner\|certificatePinner\|sha256/" output/sources/
```

## Binary Analysis

```bash
# Basic info
file target.bin
checksec --file=target.bin

# Strings
strings -n 8 target.bin | grep -i "password\|key\|secret\|token"

# Strip check
file target.bin | grep -o "stripped\|not stripped"
```

## Frida Quick Hooks

```javascript
// SSL pinning bypass
Java.perform(function() {
    var CertificatePinner = Java.use('okhttp3.CertificatePinner');
    CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function() {
        console.log('[+] SSL pinning bypassed');
    };
});

// Root detection bypass
Java.perform(function() {
    var RootCheck = Java.use('com.example.RootCheck');
    RootCheck.isRooted.implementation = function() {
        return false;
    };
});
```

## Anti-Cheat / EDR Notes

- Unhook ntdll via direct syscall
- ETW patch: `EtwEventWrite` -> ret
- AMSI bypass: `AmsiScanBuffer` -> return 0x80070057