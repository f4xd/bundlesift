/*
 * Sample bundle for the playground.
 *
 * This file is synthetic. It was written for this demo, to show what the
 * analyser finds, and it belongs to no real site. Every host is a reserved example
 * name or a private address, and every key, token and password is filler.
 * The whole file is one function that nothing calls, so loading it as a
 * script runs none of it.
 *
 * The values that look like credentials are put together from pieces with
 * "+". The analyser reads such static concatenations, while tools that scan
 * a repository for leaked secrets do not see one complete value here.
 */
function sampleBundle(modules) {
  "use strict";

  /* ------------------------------------------------------------------ */
  /* configuration                                                       */
  /* ------------------------------------------------------------------ */

  var env = {
    NODE_ENV: "production",
    PUBLIC_URL: "",
    REACT_APP_API_URL: "https://api.example.com/v2",
    REACT_APP_FEATURE_NEW_CHECKOUT: "true",
    REACT_APP_ENABLE_CHAT: "false",
  };

  var settings = {
    apiUrl: "https://api.example.com/v2",
    authDomain: "login.example.com",
    cdnHost: "cdn.example.net",
    environment: "production",
    release: "2026.12.1",
    debug: !1,
    featureFlags: { newCheckout: !0, betaDashboard: !1, maxUploadMb: 25 },
  };

  window.__APP_CONFIG__ = {
    apiBaseUrl: "/api/v2",
    assetsUrl: "//static.example.net/assets",
    supportEmail: "support@example.com",
    region: "eu-west-1",
    tenant: { tenantId: "11111111-2222-3333-4444-555555555555", name: "demo" },
  };

  var buildTarget = process.env.VITE_BUILD_TARGET;

  /* ------------------------------------------------------------------ */
  /* cloud resources (identifiers only, all made up)                     */
  /* ------------------------------------------------------------------ */

  var storage = {
    uploads: "s3://amzn-s3-demo-bucket/uploads/",
    exports: "gs://example-exports-bucket/daily/",
    identityPoolId: "eu-west-1:12345678-90ab-cdef-1234-567890abcdef",
    userPoolId: "eu-west-1_Ab12Cd34E",
    userPoolWebClientId: "0123456789abcdefghijklmnop",
  };

  var backendConfig = {
    apiKey: "demo-api-key-not-a-real-key",
    authDomain: "demo-project-0000.example.com",
    projectId: "demo-project-0000",
    storageBucket: "demo-project-0000.example.com",
    messagingSenderId: "000000000000",
    appId: "1:000000000000:web:0123456789abcdef",
  };

  /* ------------------------------------------------------------------ */
  /* values that look like secrets (all filler, see the note at the top)  */
  /* ------------------------------------------------------------------ */

  var credentials = {
    // The example key ID from the AWS documentation.
    accessKeyId: "AKIA" + "IOSFODNN7" + "EXAMPLE",
    clientSecret: "demo-" + "Qx7Lm2Kp9Rt4Wz8Ab3Cd6Ef1Gh5Ij0" + "-not-real",
    password: "correct-horse-" + "battery-staple-42",
    // Header {"alg":"HS256","typ":"JWT"}, payload {"sub":"demo-user","role":"demo","note":"not a real token"}.
    sessionToken:
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
      "." +
      "eyJzdWIiOiJkZW1vLXVzZXIiLCJyb2xlIjoiZGVtbyIsIm5vdGUiOiJub3QgYSByZWFsIHRva2VuIn0" +
      "." +
      "ZmlsbGVyLXNpZ25hdHVyZS1ub3QtcmVhbA",
    signingKey:
      "-----BEGIN " + "PRIVATE KEY-----\n" + "VEhJUy1JUy1OT1QtQS1SRUFMLUtFWS1ERU1PLU9OTFk=\n" + "-----END " + "PRIVATE KEY-----",
    database: "postgres://demo_user:" + "not-a-real-password" + "@db.internal:5432/shop",
  };

  /* ------------------------------------------------------------------ */
  /* HTTP calls                                                          */
  /* ------------------------------------------------------------------ */

  var API = "/api/v2";

  function listProducts(category, page) {
    return fetch(API + "/products?category=" + category + "&page=" + page);
  }

  function getProduct(productId) {
    return fetch(`${settings.apiUrl}/products/${productId}`, { headers: { Accept: "application/json" } });
  }

  function login(email, password) {
    return fetch("/api/v2/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: email, password: password, remember: true }),
    });
  }

  function uploadAvatar(file, caption) {
    var form = new FormData();
    form.append("avatar", file);
    form.append("caption", caption);
    var xhr = new XMLHttpRequest();
    xhr.open("PUT", "/api/v2/account/avatar");
    xhr.send(form);
  }

  var http = axios.create({ baseURL: "https://api.example.com/v2", timeout: 8000 });

  function searchOrders(query) {
    return http.get("/orders", { params: { q: query.text, status: query.status, limit: 50 } });
  }

  function cancelOrder(orderId, reason) {
    return http.post("/orders/".concat(orderId, "/cancel"), { reason: reason });
  }

  function saveAddress(address) {
    return ky.put("https://api.example.com/v2/account/address", { json: { street: address.street, city: address.city } });
  }

  function legacyReport(month) {
    return $.ajax({ url: "/legacy/reports/monthly", type: "POST", data: { month: month, format: "csv" } });
  }

  var adminApi = {
    deleteUser: function (userId) {
      return { url: "/api/v2/admin/users/" + userId, method: "DELETE" };
    },
  };

  function track(eventName) {
    navigator.sendBeacon("https://metrics.example.org/collect", JSON.stringify({ event: eventName }));
  }

  var stream = function () {
    return new EventSource("/api/v2/notifications/stream");
  };

  var routes = [
    { path: "/", component: "Home" },
    { path: "/products/:productId", component: "Product" },
    { path: "/account/orders/:orderId/invoice", component: "Invoice" },
    { path: "/admin/feature-flags", component: "Flags" },
  ];

  /* ------------------------------------------------------------------ */
  /* GraphQL                                                             */
  /* ------------------------------------------------------------------ */

  var CART_FIELDS = gql`fragment CartFields on Cart { id total items { sku quantity } }`;

  var GET_CART = gql`query GetCart($cartId: ID!) { cart(id: $cartId) { ...CartFields } viewer { id } } ${CART_FIELDS}`;

  var APPLY_COUPON = "mutation ApplyCoupon($cartId: ID!, $code: String!) { applyCoupon(cartId: $cartId, code: $code) { total } }";

  var ORDER_PLACED = {
    kind: "Document",
    definitions: [
      {
        kind: "OperationDefinition",
        operation: "subscription",
        name: { kind: "Name", value: "OrderPlaced" },
        variableDefinitions: [{ kind: "VariableDefinition", variable: { kind: "Variable", name: { kind: "Name", value: "shopId" } } }],
        selectionSet: { kind: "SelectionSet", selections: [{ kind: "Field", name: { kind: "Name", value: "orderPlaced" } }] },
      },
    ],
  };

  function fetchWishlist(userId) {
    return fetch("https://api.example.com/graphql", {
      method: "POST",
      body: JSON.stringify({
        operationName: "GetWishlist",
        variables: { userId: userId },
        extensions: { persistedQuery: { version: 1, sha256Hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" } },
      }),
    });
  }

  /* ------------------------------------------------------------------ */
  /* hosts, sockets and parameters                                       */
  /* ------------------------------------------------------------------ */

  var links = {
    docs: "https://docs.example.com/guide/getting-started",
    status: "https://status.example.org/",
    fonts: "https://fonts.example.net/css?family=Demo+Sans&display=swap",
    adminPanel: "https://admin.internal/dashboard",
    metricsNode: "http://10.20.30.40:9090/metrics",
    devServer: "http://localhost:3000/__dev__/reload",
    buildAgent: "http://build-agent:8080/job/shop",
    fallbackHost: "backup.example.org",
  };

  var liveUpdates = "wss://live.example.com/updates";

  function openChat(roomId) {
    return new WebSocket("wss://chat.example.com/rooms/" + roomId);
  }

  function shareLink(productId) {
    var params = new URLSearchParams({ utm_source: "share", ref: productId });
    params.append("lang", document.documentElement.lang);
    return "https://www.example.com/p/" + productId + "?" + params;
  }

  /* ------------------------------------------------------------------ */
  /* feature flags                                                       */
  /* ------------------------------------------------------------------ */

  function showBanner(flags) {
    if (flags.isEnabled("holiday-banner")) return true;
    return featureClient.variation("checkout-redesign", false);
  }

  /* ------------------------------------------------------------------ */
  /* places worth reading by hand                                        */
  /* ------------------------------------------------------------------ */

  function renderReview(container, review) {
    container.innerHTML = "<p class='review'>" + review.text + "</p>";
  }

  function renderBanner(props) {
    return createElement("div", { dangerouslySetInnerHTML: { __html: props.bannerHtml } });
  }

  function runWidget(source) {
    var compute = new Function("input", source);
    setTimeout("refreshWidget(" + source.length + ")", 500);
    return eval(source) || compute;
  }

  window.addEventListener("message", function (event) {
    applyTheme(event.data.theme);
  });

  window.addEventListener("message", function (event) {
    if (event.origin.indexOf("example.com") === -1) return;
    applyTheme(event.data.theme);
  });

  function afterLogin() {
    var next = new URLSearchParams(location.search).get("next");
    location.href = next;
  }

  modules.push({
    env: env,
    settings: settings,
    storage: storage,
    backendConfig: backendConfig,
    credentials: credentials,
    api: [listProducts, getProduct, login, uploadAvatar, searchOrders, cancelOrder, saveAddress, legacyReport, adminApi, track, stream],
    routes: routes,
    graphql: [GET_CART, APPLY_COUPON, ORDER_PLACED, fetchWishlist],
    links: links,
    sockets: [liveUpdates, openChat],
    helpers: [shareLink, showBanner, renderReview, renderBanner, runWidget, afterLogin, buildTarget],
  });
}
//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoic2FtcGxlLWJ1bmRsZS5qcyIsInNvdXJjZVJvb3QiOiIiLCJzb3VyY2VzIjpbIndlYnBhY2s6Ly9kZW1vLXNob3AvLi9zcmMvYXBpL2NsaWVudC50cyIsIndlYnBhY2s6Ly9kZW1vLXNob3AvLi9zcmMvcGFnZXMvQ2hlY2tvdXQudHN4Iiwid2VicGFjazovL2RlbW8tc2hvcC8uL3NyYy9jb25maWcudHMiXSwic291cmNlc0NvbnRlbnQiOlsiLy8gU3ludGhldGljIHNvdXJjZSBlbWJlZGRlZCBpbiB0aGUgc2FtcGxlIG1hcC5cbmV4cG9ydCBjb25zdCBBUElfQkFTRSA9IFwiL2FwaS92MlwiO1xuIiwiLy8gU3ludGhldGljIHNvdXJjZSBlbWJlZGRlZCBpbiB0aGUgc2FtcGxlIG1hcC5cbmV4cG9ydCBmdW5jdGlvbiBDaGVja291dCgpIHtcbiAgcmV0dXJuIG51bGw7XG59XG4iLG51bGxdLCJuYW1lcyI6WyJBUElfQkFTRSIsIkNoZWNrb3V0Il0sIm1hcHBpbmdzIjoiQUFBQSJ9
