#!/bin/bash

# AJAX Security Testing Quick Start Script
# Usage: ./quick_test.sh <target_url> [proxy]

set -e

TARGET_URL="$1"
PROXY="$2"

if [ -z "$TARGET_URL" ]; then
    echo "Usage: $0 <target_url> [proxy]"
    echo "Example: $0 https://example.com http://127.0.0.1:8080"
    exit 1
fi

echo "=========================================="
echo "AJAX Security Assessment Quick Start"
echo "Target: $TARGET_URL"
echo "=========================================="

# Check if target is reachable
echo "[INFO] Checking target accessibility..."
if ! curl -s --head "$TARGET_URL" > /dev/null; then
    echo "[ERROR] Target URL is not accessible"
    exit 1
fi
echo "[OK] Target is reachable"

# Create results directory
RESULTS_DIR="results_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$RESULTS_DIR"
echo "[INFO] Results will be saved to: $RESULTS_DIR"

# Step 1: Basic reconnaissance
echo ""
echo "[STEP 1] Basic Reconnaissance"
echo "----------------------------"

# Check for common AJAX endpoints
echo "[INFO] Checking for common AJAX endpoints..."
COMMON_ENDPOINTS=(
    "/api/"
    "/ajax/"
    "/json/"
    "/rest/"
    "/v1/"
    "/api/v1/"
    "/api/search"
    "/api/login"
    "/api/user"
)

echo "Endpoint,Status,Response_Size" > "$RESULTS_DIR/endpoint_discovery.csv"

for endpoint in "${COMMON_ENDPOINTS[@]}"; do
    if [ -n "$PROXY" ]; then
        RESPONSE=$(curl -s -w "%{http_code},%{size_download}" -o /dev/null --proxy "$PROXY" "$TARGET_URL$endpoint" 2>/dev/null || echo "000,0")
    else
        RESPONSE=$(curl -s -w "%{http_code},%{size_download}" -o /dev/null "$TARGET_URL$endpoint" 2>/dev/null || echo "000,0")
    fi
    
    STATUS=$(echo "$RESPONSE" | cut -d',' -f1)
    SIZE=$(echo "$RESPONSE" | cut -d',' -f2)
    
    echo "$endpoint,$STATUS,$SIZE" >> "$RESULTS_DIR/endpoint_discovery.csv"
    
    if [ "$STATUS" != "404" ] && [ "$STATUS" != "000" ]; then
        echo "[FOUND] $endpoint (Status: $STATUS)"
    fi
done

# Step 2: JavaScript analysis
echo ""
echo "[STEP 2] JavaScript Analysis"
echo "-----------------------------"

echo "[INFO] Downloading and analyzing JavaScript files..."
mkdir -p "$RESULTS_DIR/js_files"

# Download main page and extract JS files
if [ -n "$PROXY" ]; then
    curl -s --proxy "$PROXY" "$TARGET_URL" > "$RESULTS_DIR/main_page.html"
else
    curl -s "$TARGET_URL" > "$RESULTS_DIR/main_page.html"
fi

# Extract JavaScript file URLs
grep -oE 'src="[^"]*\.js[^"]*"' "$RESULTS_DIR/main_page.html" | \
    sed 's/src="//g' | sed 's/"//g' > "$RESULTS_DIR/js_urls.txt"

# Download JavaScript files
while IFS= read -r js_url; do
    if [[ $js_url == http* ]]; then
        filename=$(basename "$js_url" | sed 's/?.*//g')
    else
        filename=$(basename "$js_url" | sed 's/?.*//g')
        js_url="$TARGET_URL$js_url"
    fi
    
    echo "[INFO] Downloading: $filename"
    if [ -n "$PROXY" ]; then
        curl -s --proxy "$PROXY" "$js_url" > "$RESULTS_DIR/js_files/$filename" 2>/dev/null || true
    else
        curl -s "$js_url" > "$RESULTS_DIR/js_files/$filename" 2>/dev/null || true
    fi
done < "$RESULTS_DIR/js_urls.txt"

# Analyze JavaScript for AJAX patterns
echo "[INFO] Analyzing JavaScript for AJAX patterns..."
find "$RESULTS_DIR/js_files" -name "*.js" -exec grep -l "\.ajax\|XMLHttpRequest\|fetch(" {} \; > "$RESULTS_DIR/ajax_js_files.txt"

echo "[INFO] JavaScript files with AJAX patterns:"
cat "$RESULTS_DIR/ajax_js_files.txt"

# Extract potential API endpoints from JavaScript
echo "[INFO] Extracting API endpoints from JavaScript..."
find "$RESULTS_DIR/js_files" -name "*.js" -exec grep -ho "['\"]/api/[^'\"]*['\"]" {} \; | \
    sort -u | sed "s/['\"]//g" > "$RESULTS_DIR/js_api_endpoints.txt"

echo "[FOUND] Potential API endpoints from JavaScript:"
cat "$RESULTS_DIR/js_api_endpoints.txt"

# Step 3: Automated vulnerability scanning
echo ""
echo "[STEP 3] Automated Security Scanning"
echo "------------------------------------"

# Run the Python scanner
echo "[INFO] Running automated AJAX security scanner..."
SCANNER_CMD="python3 ajax_security_scanner.py \"$TARGET_URL\" --config endpoint_config.json"

if [ -n "$PROXY" ]; then
    SCANNER_CMD="$SCANNER_CMD --proxy \"$PROXY\""
fi

eval $SCANNER_CMD > "$RESULTS_DIR/vulnerability_scan.txt" 2>&1

echo "[INFO] Vulnerability scan completed. Results saved to: $RESULTS_DIR/vulnerability_scan.txt"

# Step 4: Manual testing checklist
echo ""
echo "[STEP 4] Manual Testing Checklist"
echo "---------------------------------"

cat > "$RESULTS_DIR/manual_testing_checklist.md" << 'EOF'
# Manual AJAX Security Testing Checklist

## Authentication & Session Management
- [ ] Test session handling in AJAX requests
- [ ] Verify session timeout behavior
- [ ] Check for session fixation vulnerabilities
- [ ] Test concurrent session handling

## Input Validation
- [ ] Test all parameters for XSS
- [ ] Test for SQL injection in all inputs
- [ ] Verify file upload restrictions
- [ ] Test for command injection

## Authorization
- [ ] Test horizontal privilege escalation
- [ ] Test vertical privilege escalation  
- [ ] Verify resource access controls
- [ ] Test for IDOR vulnerabilities

## CORS & Cross-Origin Issues
- [ ] Test CORS configuration
- [ ] Check for JSONP vulnerabilities
- [ ] Verify origin validation
- [ ] Test subdomain takeover scenarios

## Business Logic
- [ ] Test for race conditions
- [ ] Verify rate limiting
- [ ] Test workflow bypasses
- [ ] Check for logic flaws in multi-step processes

## Error Handling
- [ ] Test error message information disclosure
- [ ] Verify stack trace exposure
- [ ] Check for debugging information leakage
- [ ] Test exception handling

## Performance & DoS
- [ ] Test for resource exhaustion
- [ ] Verify request size limits
- [ ] Test for algorithmic complexity attacks
- [ ] Check for memory exhaustion
EOF

echo "[INFO] Manual testing checklist created: $RESULTS_DIR/manual_testing_checklist.md"

# Step 5: Generate summary report
echo ""
echo "[STEP 5] Generating Summary Report"
echo "---------------------------------"

cat > "$RESULTS_DIR/assessment_summary.md" << EOF
# AJAX Security Assessment Summary

**Target:** $TARGET_URL  
**Date:** $(date)  
**Tester:** $(whoami)

## Discovery Summary

### Endpoints Found
\`\`\`
$(grep -v "404\|000" "$RESULTS_DIR/endpoint_discovery.csv" | grep -v "Endpoint,Status" || echo "No additional endpoints found")
\`\`\`

### JavaScript Files with AJAX
\`\`\`
$(cat "$RESULTS_DIR/ajax_js_files.txt" || echo "No JavaScript files with AJAX patterns found")
\`\`\`

### API Endpoints from JavaScript Analysis
\`\`\`
$(cat "$RESULTS_DIR/js_api_endpoints.txt" || echo "No API endpoints found in JavaScript")
\`\`\`

## Vulnerability Scan Results

\`\`\`
$(tail -n 20 "$RESULTS_DIR/vulnerability_scan.txt" || echo "Vulnerability scan results not available")
\`\`\`

## Recommendations

1. **Immediate Actions:**
   - Review all identified vulnerabilities in vulnerability_scan.txt
   - Implement proper input validation and output encoding
   - Configure CORS policies securely

2. **Security Enhancements:**
   - Implement CSRF protection for state-changing operations
   - Add rate limiting to prevent abuse
   - Ensure proper session management

3. **Monitoring:**
   - Implement security logging for AJAX endpoints
   - Set up alerting for suspicious patterns
   - Regular security assessments

## Files Generated

- \`endpoint_discovery.csv\` - Discovered endpoints and their status
- \`js_api_endpoints.txt\` - API endpoints found in JavaScript
- \`vulnerability_scan.txt\` - Automated vulnerability scan results
- \`manual_testing_checklist.md\` - Manual testing tasks
- \`assessment_summary.md\` - This summary report

EOF

echo "[COMPLETE] AJAX Security Assessment Complete!"
echo ""
echo "Results Summary:"
echo "================"
echo "📁 Results Directory: $RESULTS_DIR"
echo "📄 Summary Report: $RESULTS_DIR/assessment_summary.md"
echo "🔍 Vulnerability Scan: $RESULTS_DIR/vulnerability_scan.txt"
echo "📋 Manual Checklist: $RESULTS_DIR/manual_testing_checklist.md"
echo ""
echo "Next Steps:"
echo "1. Review the vulnerability scan results"
echo "2. Complete the manual testing checklist"
echo "3. Document and report any findings"
echo "4. Provide remediation recommendations"