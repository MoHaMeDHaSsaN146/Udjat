# Manual verification (benign, detection-only) — ginandjuice.shop

Date: 2026-10-26. The Udjat API was used for the scan and the four probe
verdicts; these requests are the human-review cross-check from the reviewer's
host. No exploitation, no data extraction, no file reads, no OAST.

## 1. SQL injection — `/catalog?category=`

Tool verdict (match 7): `confirmed`, 6/6 requests, in-house fallback.

| Request | Status | Bytes | Products |
|---|---|---|---|
| `?category=Gin` | 200 | 13109 | 9 |
| `?category=Gin'` | 500 | 3761 | 0 |
| `?category=Gin' AND '1'='1` | 200 | 13153 | 9 |
| `?category=Gin' AND '1'='2` | 200 | 9414 | 0 |
| `?category=Gin' AND 1=1-- -` | 200 | 13140 | 9 |
| `?category=Gin' AND 1=2-- -` | 200 | 9401 | 0 |

The quote alone produces HTTP 500, and the boolean pair changes the product
list (9 vs 0). This is a real SQL injection, not an artefact of the reflected
`Set-Cookie: category=...` header.

## 2. HTTP response header injection — `/catalog?category=`

Request (percent-encoded CRLF):

```
GET /catalog?category=Gin%0D%0AX-Udjat-Canary%3A%20yes HTTP/1.1
```

Response headers included:

```
Set-Cookie: category=Gin
X-Udjat-Canary: yes; Secure; HttpOnly
```

The CRLF splits the `Set-Cookie` header and creates an attacker-named response
header. This is the vendor-listed response header injection on `/catalog`.

## 3. Reflected XSS — `POST /login` (username)

1. `GET /login` (keep cookies), read the hidden `csrf`.
2. `POST /login` with `csrf=<token>&username=%27%3BUDJATQ%3D1%3B%2F%2F`.

Response body contains:

```
var username = '';UDJATQ=1;//';
document.getElementById('usernameInput').value = username;
```

The single quote is not escaped, so the payload terminates the JavaScript
string and the remainder executes in the page. Confirmed reflected XSS /
reflected DOM data manipulation on `/login`.

## 4. XXE — `POST /catalog/product/stock`

The page's `xmlStockCheckPayload.js` builds:

```xml
<stockCheck><productId>..</productId><storeId>..</storeId></stockCheck>
```

Internal-entity check (no file read, no network):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE stockCheck [<!ENTITY pid "999">]>
<stockCheck><productId>&pid;</productId><storeId>1</storeId></stockCheck>
```

| Body | Status | Response |
|---|---|---|
| plain `productId=1` | 200 | `350` |
| plain `productId=2` | 200 | `953` |
| `&pid;` with entity `999` | 400 | `"No such product or store"` |
| `&pid;` with entity `2` | 200 | stock value |

The entity is expanded before validation (999 becomes an invalid product and
is rejected; 2 is accepted), which proves XXE processing. No external entity,
file read or data extraction was attempted.

## 5. Client-side template injection — `/catalog?searchTerm={{7*7}}`

`{{7*7}}` is reflected raw inside `var searchText = '{{7*7}}';` and the page has
`ng-app`, so AngularJS may compile it. The literal braces were not verified to
evaluate to 49 in a browser; treat this as "vendor-listed, not independently
confirmed" rather than a proven XSS.

## 6. Base64-encoded parameter — `TrackingId` cookie

`GET /catalog?category=Gin` sets:

```
TrackingId=eyJ0eXBlIjoiY2xhc3MiLCJ2YWx1ZSI6InBJaGhTdHhlVEZObWpjaEIifQ==
```

Decoded:

```json
{"type":"class","value":"pIhhStxeTFNmjchB"}
```

The tool does not decode base64 values or test cookies as injection carriers;
its only parameter bridge is the query string.

## 7. False-positive checks on tool suggestions

- `robots-sensitive-path-disclosure-scan` matched `/robots.txt` from the
  Wayback URL alone. `GET /robots.txt` returns the site's HTML **404** page
  (soft 404), not a robots document. False positive.
- `response-file-download-json` matched `/blog/?search=test` on the words
  "search" and "api" in the URL/parameter only. The endpoint returns an HTML
  blog page, not a JSON download. False positive.
- `transport-hygiene-check` is a coverage reminder, not a vulnerability.

## 8. Dependency — AngularJS 1.7.7

`/resources/js/angular_1-7-7.js` is served by the site and the vendor lists it
as a vulnerable dependency. Udjat's tech fingerprint recorded only "React"; it
does not run a dependency/CVE matcher over served JavaScript.
