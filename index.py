"""Eldorado -> Shopify inventory sync.

Standalone Flask service (deployable on seenode):
  * installs into a Shopify store through OAuth and keeps the offline token in PostgreSQL;
  * once every SYNC_INTERVAL_HOURS opens every Shopify product tagged `eldorado-import`,
    reads the available quantity from the saved Eldorado product page and writes it to
    Shopify;
  * sets the product status (ACTIVE / DRAFT) from availability, the same rules as the
    original Node app.

Prices are never changed.
"""

import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlparse

import psycopg
import requests
from apscheduler.executors.pool import ThreadPoolExecutor
from apscheduler.schedulers.background import BackgroundScheduler
from flask import Flask, jsonify, make_response, redirect, request
from itsdangerous import BadSignature, URLSafeTimedSerializer
from psycopg.rows import dict_row
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service

try:  # Local development only; on seenode variables come from the dashboard.
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def env(name, default=""):
    return os.getenv(name, default).strip()


CLIENT_ID = env("CLIENT_ID")
API_SECRET = env("API_SECRET")
APP_URL = env("APP_URL").rstrip("/")
SECRET_KEY = env("SECRET_KEY") or API_SECRET or secrets.token_hex(32)
SHOPIFY_SCOPES = env(
    "SHOPIFY_SCOPES",
    "read_products,write_products,read_inventory,write_inventory,read_locations",
)
SHOPIFY_API_VERSION = env("SHOPIFY_API_VERSION", "2026-07")
DATABASE_URL = env("DATABASE_URL")

ELDORADO_URL = env("ELDORADO_URL", "https://www.eldorado.net").rstrip("/")
ELDORADO_USERNAME = env("ELDORADO_USERNAME")
ELDORADO_PASSWORD = env("ELDORADO_PASSWORD")

SHOPIFY_LOCATION_ID = env("SHOPIFY_LOCATION_ID")
SYNC_TAG = env("SYNC_TAG", "eldorado-import")
SYNC_INTERVAL_HOURS = float(env("SYNC_INTERVAL_HOURS", "24") or 24)
SYNC_SECRET = env("SYNC_SECRET")
SCHEDULER_ENABLED = env("SCHEDULER_ENABLED", "true").lower() not in {"0", "false", "no"}

CHROME_BIN = env("CHROME_BIN")
CHROMEDRIVER_PATH = env("CHROMEDRIVER_PATH")

PORT = int(env("PORT", "80") or 80)

RETRY_DELAYS_SECONDS = [5, 10]
# Live page but no stock line: reload it this many times before giving up.
QUANTITY_RETRY_DELAYS_SECONDS = [10, 10]
# Chrome grows in memory page by page; restart it regularly so small servers survive.
BROWSER_RESTART_EVERY = int(env("BROWSER_RESTART_EVERY", "20") or 20)
PROGRESS_EVERY = 5
STALE_RUN_AFTER = timedelta(minutes=15)
KEEP_RUNS = 30

# Log to stdout: some hosts (seenode) show only stdout in the service logs.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stdout,
    force=True,
)
log = logging.getLogger("eldorado-sync")

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY
signer = URLSafeTimedSerializer(SECRET_KEY, salt="eldorado-admin")


# ---------------------------------------------------------------------------
# Database (PostgreSQL)
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS shops (
    shop TEXT PRIMARY KEY,
    access_token TEXT NOT NULL,
    refresh_token TEXT,
    token_expires_at TIMESTAMPTZ,
    scope TEXT,
    installed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS oauth_states (
    state TEXT PRIMARY KEY,
    shop TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS sync_runs (
    id BIGSERIAL PRIMARY KEY,
    shop TEXT NOT NULL,
    trigger TEXT NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'running',
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    requested_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    skipped_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT
);
CREATE INDEX IF NOT EXISTS sync_runs_shop_started ON sync_runs (shop, started_at DESC);
CREATE TABLE IF NOT EXISTS sync_items (
    id BIGSERIAL PRIMARY KEY,
    run_id BIGINT NOT NULL REFERENCES sync_runs(id) ON DELETE CASCADE,
    sku TEXT NOT NULL,
    title TEXT,
    status TEXT NOT NULL,
    quantity INTEGER,
    source_url TEXT,
    message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sync_items_run ON sync_items (run_id, id);
"""


@contextmanager
def db():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")
    with psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row) as connection:
        yield connection


def init_db():
    with db() as connection:
        connection.execute(SCHEMA)


def utcnow():
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Shopify OAuth and tokens
# ---------------------------------------------------------------------------

SHOP_RE = re.compile(r"^[a-z0-9][a-z0-9-]*\.myshopify\.com$")


def normalize_shop(value):
    shop = str(value or "").strip().lower()
    if not SHOP_RE.match(shop):
        raise ValueError(f"Invalid Shopify shop domain: {value!r}")
    return shop


def verify_query_hmac(args):
    received = args.get("hmac", "")
    if not received or not API_SECRET:
        return False
    pairs = sorted(
        (key, value)
        for key, value in args.items(multi=True)
        if key not in {"hmac", "signature"}
    )
    message = "&".join(f"{key}={value}" for key, value in pairs)
    expected = hmac.new(API_SECRET.encode(), message.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(received, expected)


def verify_webhook(raw_body, received):
    if not received or not API_SECRET:
        return False
    expected = base64.b64encode(
        hmac.new(API_SECRET.encode(), raw_body, hashlib.sha256).digest()
    ).decode()
    return hmac.compare_digest(received, expected)


def save_token(shop, payload):
    expires_at = None
    if payload.get("expires_in"):
        expires_at = utcnow() + timedelta(seconds=int(payload["expires_in"]))
    with db() as connection:
        connection.execute(
            """
            INSERT INTO shops (shop, access_token, refresh_token, token_expires_at, scope)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (shop) DO UPDATE SET
              access_token = EXCLUDED.access_token,
              refresh_token = EXCLUDED.refresh_token,
              token_expires_at = EXCLUDED.token_expires_at,
              scope = COALESCE(EXCLUDED.scope, shops.scope),
              updated_at = now()
            """,
            (
                shop,
                payload["access_token"],
                payload.get("refresh_token"),
                expires_at,
                payload.get("scope"),
            ),
        )


def installed_shops():
    with db() as connection:
        return [row["shop"] for row in connection.execute("SELECT shop FROM shops ORDER BY shop")]


def delete_shop(shop):
    with db() as connection:
        connection.execute("DELETE FROM shops WHERE shop = %s", (shop,))


def access_token(shop):
    """Return a valid offline token, refreshing an expiring token when needed."""
    with db() as connection:
        row = connection.execute("SELECT * FROM shops WHERE shop = %s", (shop,)).fetchone()
    if not row:
        return None
    expires_at = row["token_expires_at"]
    if not expires_at or expires_at - utcnow() > timedelta(minutes=10):
        return row["access_token"]
    if not row["refresh_token"]:
        return row["access_token"]
    log.info("[auth] refreshing access token for %s", shop)
    response = requests.post(
        f"https://{shop}/admin/oauth/access_token",
        json={
            "client_id": CLIENT_ID,
            "client_secret": API_SECRET,
            "grant_type": "refresh_token",
            "refresh_token": row["refresh_token"],
        },
        timeout=30,
    )
    response.raise_for_status()
    payload = response.json()
    save_token(shop, payload)
    return payload["access_token"]


def create_oauth_state(shop):
    state = secrets.token_urlsafe(32)
    with db() as connection:
        connection.execute("DELETE FROM oauth_states WHERE expires_at < now()")
        connection.execute(
            "INSERT INTO oauth_states (state, shop, expires_at) VALUES (%s, %s, %s)",
            (state, shop, utcnow() + timedelta(minutes=10)),
        )
    return state


def consume_oauth_state(state, shop):
    with db() as connection:
        row = connection.execute(
            "DELETE FROM oauth_states WHERE state = %s RETURNING shop, expires_at",
            (state,),
        ).fetchone()
    return bool(row) and row["shop"] == shop and row["expires_at"] > utcnow()


# ---------------------------------------------------------------------------
# Shopify Admin GraphQL
# ---------------------------------------------------------------------------

class Shopify:
    def __init__(self, shop):
        token = access_token(shop)
        if not token:
            raise RuntimeError(f"The app is not installed for {shop}")
        self.shop = shop
        self.url = f"https://{shop}/admin/api/{SHOPIFY_API_VERSION}/graphql.json"
        self.session = requests.Session()
        self.session.headers.update({
            "Content-Type": "application/json",
            "X-Shopify-Access-Token": token,
        })

    def execute(self, query, variables=None, attempts=5):
        for attempt in range(1, attempts + 1):
            try:
                response = self.session.post(
                    self.url,
                    json={"query": query, "variables": variables or {}},
                    timeout=60,
                )
            except requests.RequestException:
                if attempt == attempts:
                    raise
                time.sleep(2 * attempt)
                continue
            if response.status_code in {429, 500, 502, 503, 504} and attempt < attempts:
                time.sleep(2 * attempt)
                continue
            response.raise_for_status()
            payload = response.json()
            errors = payload.get("errors") or []
            throttled = any(
                (error.get("extensions") or {}).get("code") == "THROTTLED" for error in errors
            )
            if throttled and attempt < attempts:
                time.sleep(2 * attempt)
                continue
            if errors:
                raise RuntimeError(f"Shopify GraphQL error: {json.dumps(errors)}")
            return payload["data"]
        raise RuntimeError("Shopify request failed after retries")

    def tagged_products(self):
        query = """
        query EldoradoProducts($after: String, $query: String!) {
          products(first: 50, after: $after, query: $query) {
            nodes {
              id
              title
              sourceUrl: metafield(namespace: "eldorado", key: "source_url") { value }
              variants(first: 100) {
                nodes { sku inventoryItem { id tracked } }
              }
            }
            pageInfo { hasNextPage endCursor }
          }
        }
        """
        products, after = [], None
        while True:
            page = self.execute(query, {"after": after, "query": f"tag:{SYNC_TAG}"})["products"]
            products.extend(page["nodes"])
            if not page["pageInfo"]["hasNextPage"]:
                return products
            after = page["pageInfo"]["endCursor"]

    def location_id(self):
        if SHOPIFY_LOCATION_ID:
            if SHOPIFY_LOCATION_ID.isdigit():
                return f"gid://shopify/Location/{SHOPIFY_LOCATION_ID}"
            return SHOPIFY_LOCATION_ID
        data = self.execute(
            'query { locations(first: 20, query: "active:true") { nodes { id name } } }'
        )
        nodes = data["locations"]["nodes"]
        if not nodes:
            raise RuntimeError("The shop has no active inventory location")
        return nodes[0]["id"]

    def set_inventory(self, location_id, inventory_item_id, quantity):
        mutation = """
        mutation EldoradoSetInventory($input: InventorySetQuantitiesInput!, $key: String!) {
          inventorySetQuantities(input: $input) @idempotent(key: $key) {
            userErrors { code field message }
          }
        }
        """
        data = self.execute(mutation, {
            "key": str(uuid.uuid4()),
            "input": {
                "name": "available",
                "reason": "correction",
                "referenceDocumentUri": "eldorado://daily-sync",
                "quantities": [{
                    "inventoryItemId": inventory_item_id,
                    "locationId": location_id,
                    "quantity": quantity,
                    "changeFromQuantity": None,
                }],
            },
        })
        errors = data["inventorySetQuantities"]["userErrors"]
        if errors:
            raise RuntimeError("; ".join(error["message"] for error in errors))

    def set_product_status(self, product_id, status):
        mutation = """
        mutation EldoradoUpdateProductStatus($product: ProductUpdateInput!) {
          productUpdate(product: $product) {
            product { id status }
            userErrors { field message }
          }
        }
        """
        data = self.execute(mutation, {"product": {"id": product_id, "status": status}})
        errors = data["productUpdate"]["userErrors"]
        if errors:
            raise RuntimeError("; ".join(error["message"] for error in errors))

    def register_uninstall_webhook(self):
        mutation = """
        mutation Webhook($callbackUrl: URL!) {
          webhookSubscriptionCreate(
            topic: APP_UNINSTALLED,
            webhookSubscription: { callbackUrl: $callbackUrl, format: JSON }
          ) { userErrors { field message } }
        }
        """
        self.execute(mutation, {"callbackUrl": f"{APP_URL}/webhooks/app-uninstalled"})


# ---------------------------------------------------------------------------
# Eldorado (Selenium)
# ---------------------------------------------------------------------------

def normalize_sku(sku):
    value = str(sku or "").strip()
    return value[2:] if value[:2].upper() == "EL" else value


def parse_commerce_text(body_text):
    """Return the available quantity from the Eldorado product page text (or None)."""
    text = str(body_text or "")
    has_map_price = re.search(r"\bMAP\s*Price\s*:\s*\$?\s*[\d,]+(?:\.\d{1,2})?", text, re.I)
    available = (
        re.search(r"([\d,]+)\s+(?:Available|In Stock)\b", text, re.I)
        or re.search(r"\b(?:Available|In Stock|Quantity|Qty)\s*:?\s*([\d,]+)\b", text, re.I)
    )
    if available:
        digits = re.sub(r"\D", "", available.group(1))
        quantity = int(digits) if digits else None
    elif re.search(r"Out of stock", text, re.I):
        quantity = 0
    else:
        quantity = None
    if has_map_price and quantity is None:
        raise RuntimeError(QUANTITY_NOT_FOUND)
    return quantity


def should_draft_for_source_error(message):
    value = str(message or "")
    # "Available quantity was not found" is not here: the page is live, so the
    # variant gets inventory 0 and keeps its status (see sync_shop).
    return bool(
        re.search(r"Eldorado source URL is no longer available", value, re.I)
        or re.search(r"Eldorado source URL is missing", value, re.I)
        or re.search(r"(?:^|[/-])replace-me(?:[/-]|$)", value, re.I)
    )


QUANTITY_NOT_FOUND = "Available quantity was not found on the Eldorado page"
QUANTITY_NOT_FOUND_RE = re.compile(re.escape(QUANTITY_NOT_FOUND), re.I)


RETRYABLE_RE = re.compile(
    r"(?:timed? out|timeout|net::ERR_|ECONNRESET|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|"
    r"socket hang up|network error|connection (?:error|reset|refused|closed)|disconnected|"
    r"invalid session id|no such window|browser has closed|chrome not reachable|"
    r"tab crashed|unable to connect)",
    re.I,
)
LOST_BROWSER_RE = re.compile(
    r"(?:disconnected|invalid session id|no such window|browser has closed|"
    r"chrome not reachable|tab crashed)",
    re.I,
)


def error_text(error):
    message = getattr(error, "msg", None) or str(error) or error.__class__.__name__
    return f"{error.__class__.__name__}: {message}" if error.__class__.__name__ in {
        "TimeoutException", "WebDriverException",
    } else message


def is_retryable(message):
    return bool(RETRYABLE_RE.search(str(message or "")))


def create_driver():
    options = Options()
    for argument in (
        "--headless=new", "--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
        "--disable-extensions", "--window-size=1440,1200",
        # Keep memory low on small servers (512 MB): no images, one renderer, no extras.
        "--blink-settings=imagesEnabled=false", "--renderer-process-limit=1",
        "--disable-background-networking", "--disable-renderer-backgrounding",
        "--disable-features=Translate,BackForwardCache,MediaRouter,OptimizationHints",
        "--js-flags=--max-old-space-size=256", "--mute-audio",
    ):
        options.add_argument(argument)
    options.add_experimental_option(
        "prefs", {"profile.managed_default_content_settings.images": 2}
    )
    if CHROME_BIN:
        options.binary_location = CHROME_BIN
    service = Service(executable_path=CHROMEDRIVER_PATH) if CHROMEDRIVER_PATH else Service()
    driver = webdriver.Chrome(options=options, service=service)
    driver.set_page_load_timeout(60)
    return driver


def wait_for(driver, condition, timeout, message):
    deadline = time.time() + timeout
    while True:
        result = condition()
        if result:
            return result
        if time.time() >= deadline:
            raise TimeoutError(message)
        time.sleep(0.25)


AGE_GATE_SCRIPT = r"""
const gate = document.querySelector('.eldo-age-gate-card');
if (!gate || gate.getClientRects().length === 0) return { present: false };
const buttons = [...gate.querySelectorAll('button, a[href]')];
const label = (node) => String(node.textContent || '').replace(/\s+/g, ' ').trim();
const confirm = buttons.find((node) =>
  /(?:yes|enter|continue|confirm|agree|accept|I am|18|21)/i.test(label(node)) &&
  !/(?:no|exit|leave|under)/i.test(label(node)));
if (!confirm) return { present: true, labels: buttons.map(label) };
confirm.click();
return { present: true, clicked: true };
"""

AGE_GATE_CLOSED_SCRIPT = r"""
const gate = document.querySelector('.eldo-age-gate-card');
return !gate || gate.getClientRects().length === 0;
"""

LOGIN_FIELDS_SCRIPT = r"""
return Boolean(document.querySelector("input#email, input[name='email'], input[type='email']") &&
  document.querySelector("input#password, input[name='password'], input[type='password']"));
"""

LOGIN_SUBMIT_SCRIPT = r"""
const email = document.querySelector("input#email, input[name='email'], input[type='email']");
const password = document.querySelector("input#password, input[name='password'], input[type='password']");
const submit = document.querySelector("button[type='submit']");
if (!email || !password || !submit) return false;
const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
for (const [input, value] of [[email, arguments[0]], [password, arguments[1]]]) {
  setter.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
}
submit.scrollIntoView({ block: 'center' });
submit.click();
return true;
"""

LOGIN_STATE_SCRIPT = r"""
const body = document.body?.innerText || '';
const challenge = [...document.querySelectorAll("iframe[src*='recaptcha']")]
  .some((frame) => /challenge/i.test(frame.title || ''));
return { body, challenge };
"""

PAGE_SKU_SCRIPT = r"""
const normalize = (value) => String(value || '').replace(/\s+/g, ' ').trim();
for (const container of document.querySelectorAll('div.mb-4.text-sm.text-gray-600')) {
  for (const span of container.querySelectorAll('span')) {
    const match = normalize(span.textContent).match(/^SKU\s*:\s*([A-Z0-9][A-Z0-9-]{2,})(?:\s*\|.*)?$/i);
    if (match?.[1]) return match[1];
  }
}
const main = document.querySelector('main') || document.body;
for (const node of main.querySelectorAll('[itemprop="sku"], [data-product-sku], [data-sku]')) {
  const raw = node.getAttribute('content') || node.getAttribute('data-product-sku') ||
    node.getAttribute('data-sku') || node.textContent;
  const value = normalize(raw);
  if (/^[A-Z0-9][A-Z0-9-]{2,}$/i.test(value)) return value;
}
return '';
"""

BODY_TEXT_SCRIPT = "return document.body?.innerText || ''"


def dismiss_age_gate(driver):
    result = driver.execute_script(AGE_GATE_SCRIPT) or {}
    if not result.get("present"):
        return
    if not result.get("clicked"):
        labels = ", ".join(result.get("labels") or [])
        raise RuntimeError(
            f"Eldorado age confirmation button was not found{f' ({labels})' if labels else ''}"
        )
    wait_for(
        driver,
        lambda: driver.execute_script(AGE_GATE_CLOSED_SCRIPT),
        10,
        "Eldorado age confirmation did not close",
    )


def login_eldorado(driver):
    missing = [
        name for name, value in (
            ("ELDORADO_USERNAME", ELDORADO_USERNAME),
            ("ELDORADO_PASSWORD", ELDORADO_PASSWORD),
        ) if not value
    ]
    if missing:
        raise RuntimeError(f"Missing environment variables: {', '.join(missing)}")
    driver.get(f"{ELDORADO_URL}/account/login")
    dismiss_age_gate(driver)
    wait_for(
        driver,
        lambda: driver.execute_script(LOGIN_FIELDS_SCRIPT),
        30,
        "Eldorado login fields were not found",
    )
    time.sleep(0.75)  # The age gate is mounted client-side and can appear late.
    dismiss_age_gate(driver)
    if not driver.execute_script(LOGIN_SUBMIT_SCRIPT, ELDORADO_USERNAME, ELDORADO_PASSWORD):
        raise RuntimeError("Eldorado login form changed and could not be submitted")

    failure_re = re.compile(r"invalid|incorrect|failed|unable to sign in|does not match", re.I)

    def signed_in():
        if "/account/login" not in driver.current_url:
            return True
        state = driver.execute_script(LOGIN_STATE_SCRIPT) or {}
        body = str(state.get("body") or "")
        if failure_re.search(body):
            line = next((line for line in body.splitlines() if failure_re.search(line)), "")
            raise RuntimeError(f"Eldorado login failed: {line or 'check credentials'}")
        if state.get("challenge"):
            raise RuntimeError("Eldorado requires an interactive reCAPTCHA challenge")
        return False

    wait_for(driver, signed_in, 30, "Eldorado did not complete sign-in")


def eldorado_quantity(driver, requested_sku, saved_source_url):
    """Open the saved Eldorado page, check the SKU and return (quantity, url)."""
    url = str(saved_source_url or "").strip()
    if not url:
        raise RuntimeError(f"Eldorado source URL is missing for Shopify SKU {requested_sku}")
    parsed, base = urlparse(url), urlparse(ELDORADO_URL)
    if (parsed.scheme, parsed.netloc) != (base.scheme, base.netloc):
        raise RuntimeError(f"Unsupported Eldorado source URL for SKU {requested_sku}: {url}")

    driver.get(url)
    wait_for(
        driver,
        lambda: driver.execute_script(
            "return document.querySelector('main') && document.body?.innerText?.length > 0"
        ),
        30,
        "Eldorado page did not load (timeout)",
    )
    initial_text = str(driver.execute_script(BODY_TEXT_SCRIPT) or "")
    if re.search(r"(?:page|product) not found|whoops, our bad|could not be found", initial_text, re.I):
        raise RuntimeError(f"Eldorado source URL is no longer available: {url}")

    try:
        page_sku = wait_for(
            driver, lambda: driver.execute_script(PAGE_SKU_SCRIPT), 15, "SKU not found"
        )
    except TimeoutError:
        page_sku = ""
    page_sku = str(page_sku or "").strip()
    if page_sku.lower() != requested_sku.lower():
        raise RuntimeError(
            f"SKU mismatch: Shopify has {requested_sku}, Eldorado page has {page_sku or 'none'}"
        )

    stock_re = re.compile(r"[\d,]+\s+(?:Available|In Stock)\b|Out of stock", re.I)
    try:
        wait_for(
            driver,
            lambda: stock_re.search(str(driver.execute_script(BODY_TEXT_SCRIPT) or "")),
            20,
            "stock text not found",
        )
    except TimeoutError:
        pass
    quantity = parse_commerce_text(driver.execute_script(BODY_TEXT_SCRIPT))
    return quantity, url


# ---------------------------------------------------------------------------
# Sync runs
# ---------------------------------------------------------------------------

def close_stale_runs(shop=None):
    """Mark runs that stopped sending heartbeats (process restart) as interrupted."""
    with db() as connection:
        connection.execute(
            """
            UPDATE sync_runs
               SET status = 'interrupted', finished_at = now(),
                   error_message = COALESCE(error_message,
                     'Stopped without finishing (server restart or crash)')
             WHERE status = 'running' AND heartbeat_at < %s
               AND (%s::text IS NULL OR shop = %s)
            """,
            (utcnow() - STALE_RUN_AFTER, shop, shop),
        )


def running_run(shop):
    close_stale_runs(shop)
    with db() as connection:
        return connection.execute(
            "SELECT * FROM sync_runs WHERE shop = %s AND status = 'running' "
            "ORDER BY started_at DESC LIMIT 1",
            (shop,),
        ).fetchone()


def last_finished_run(shop, include_dry_runs=False):
    with db() as connection:
        return connection.execute(
            f"""
            SELECT * FROM sync_runs
             WHERE shop = %s AND finished_at IS NOT NULL
               AND status IN ('success', 'partial', 'failed')
               {'' if include_dry_runs else 'AND dry_run = FALSE'}
             ORDER BY finished_at DESC LIMIT 1
            """,
            (shop,),
        ).fetchone()


def next_sync_at(shop):
    last = last_finished_run(shop)
    if not last:
        return utcnow()
    if last["status"] == "failed":
        # The whole run failed (e.g. Eldorado login): try again in an hour.
        return last["finished_at"] + timedelta(hours=min(1, SYNC_INTERVAL_HOURS))
    return last["finished_at"] + timedelta(hours=SYNC_INTERVAL_HOURS)


class SyncRecorder:
    def __init__(self, shop, trigger, dry_run):
        self.shop = shop
        with db() as connection:
            row = connection.execute(
                "INSERT INTO sync_runs (shop, trigger, dry_run) VALUES (%s, %s, %s) RETURNING id",
                (shop, trigger, dry_run),
            ).fetchone()
            connection.execute(
                """
                DELETE FROM sync_runs WHERE shop = %s AND id NOT IN (
                  SELECT id FROM sync_runs WHERE shop = %s ORDER BY started_at DESC LIMIT %s)
                """,
                (shop, shop, KEEP_RUNS),
            )
        self.id = row["id"]

    def update(self, **fields):
        if not fields:
            return
        columns = ", ".join(f"{name} = %s" for name in fields)
        with db() as connection:
            connection.execute(
                f"UPDATE sync_runs SET {columns}, heartbeat_at = now() WHERE id = %s",
                (*fields.values(), self.id),
            )

    def item(self, sku, title, status, message, quantity=None, source_url=None):
        with db() as connection:
            connection.execute(
                """
                INSERT INTO sync_items (run_id, sku, title, status, quantity, source_url, message)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (self.id, sku, title, status, quantity, source_url, message),
            )
            connection.execute(
                "UPDATE sync_runs SET heartbeat_at = now() WHERE id = %s", (self.id,)
            )


_run_lock = threading.Lock()  # One Chrome session per process at a time.


def start_sync(shop, trigger="manual", dry_run=False, limit=None):
    """Start a background sync. Returns (started, message)."""
    if running_run(shop):
        return False, "A synchronization is already running for this shop"
    if not _run_lock.acquire(blocking=False):
        return False, "A synchronization is already running on this server"

    def worker():
        try:
            sync_shop(shop, trigger=trigger, dry_run=dry_run, limit=limit)
        except Exception:  # Already recorded in the run; keep the thread quiet.
            log.exception("[sync] %s failed", shop)
        finally:
            _run_lock.release()

    threading.Thread(target=worker, name=f"sync-{shop}", daemon=True).start()
    return True, "Synchronization started"


def memory_mb():
    """Container memory in use (cgroup v2/v1), or None when it cannot be read."""
    for path in ("/sys/fs/cgroup/memory.current", "/sys/fs/cgroup/memory/memory.usage_in_bytes"):
        try:
            with open(path) as handle:
                return int(handle.read().strip()) // (1024 * 1024)
        except (OSError, ValueError):
            continue
    return None


def memory_limit_mb():
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            with open(path) as handle:
                value = handle.read().strip()
            if value.isdigit() and int(value) < 1 << 50:
                return int(value) // (1024 * 1024)
        except OSError:
            continue
    return None


def memory_note():
    used, limit = memory_mb(), memory_limit_mb()
    if used is None:
        return "memory n/a"
    return f"memory {used}/{limit} MB" if limit else f"memory {used} MB"


def duration(seconds):
    seconds = int(max(0, seconds))
    return f"{seconds // 3600}h{seconds % 3600 // 60:02d}m" if seconds >= 3600 else f"{seconds // 60}m{seconds % 60:02d}s"


def sync_shop(shop, trigger="manual", dry_run=False, limit=None):
    recorder = SyncRecorder(shop, trigger, dry_run)
    prefix = f"[sync:{str(recorder.id)[:8]}{' dry-run' if dry_run else ''}]"
    driver = None
    started = time.time()
    try:
        log.info("%s step 1/4: loading products tagged %s from Shopify (%s, trigger=%s)",
                 prefix, SYNC_TAG, shop, trigger)
        shopify = Shopify(shop)
        products = shopify.tagged_products()
        variants = [
            (variant, product)
            for product in products
            for variant in product["variants"]["nodes"]
        ]
        if limit:
            variants = variants[: int(limit)]
            products_in_scope = {product["id"] for _, product in variants}
            products = [product for product in products if product["id"] in products_in_scope]
        recorder.update(requested_count=len(variants))
        log.info("%s START shop=%s products=%s variants=%s", prefix, shop, len(products), len(variants))

        location_id = shopify.location_id()
        log.info("%s inventory location: %s", prefix, location_id)
        log.info("%s step 2/4: starting Chrome and signing in to Eldorado (%s)", prefix, memory_note())
        step_started = time.time()
        driver = create_driver()
        login_eldorado(driver)
        log.info("%s signed in to Eldorado in %.1fs (%s)", prefix, time.time() - step_started, memory_note())
        log.info("%s step 3/4: checking %s variants on Eldorado and writing inventory", prefix, len(variants))
        loop_started = time.time()
        total = len(variants)

        availability = {
            product["id"]: {
                "product": product, "quantities": [], "incomplete": False,
                "force_draft": False, "reasons": [],
            }
            for product in products
        }
        success = errors = skipped = 0
        pages_opened = 0

        for index, (variant, product) in enumerate(variants, start=1):
            state = availability[product["id"]]
            sku = str(variant.get("sku") or "").strip()
            inventory_item = variant.get("inventoryItem") or {}
            if not sku or not inventory_item.get("tracked"):
                state["incomplete"] = True
                skipped += 1
                reason = "SKU is empty" if not sku else "Inventory is not tracked"
                recorder.item(sku or "(empty)", product["title"], "skipped", reason)
                log.info("%s [%s/%s] %s SKIPPED: %s | %s", prefix, index, total,
                         sku or "(empty)", reason, product["title"])
                continue

            saved_url = (product.get("sourceUrl") or {}).get("value")
            try:
                quantity = source_url = None
                retries = quantity_retries = 0
                pages_opened += 1
                restart_browser = pages_opened > BROWSER_RESTART_EVERY
                if restart_browser:
                    pages_opened = 1
                    log.info("%s restarting Chrome to free memory (%s)", prefix, memory_note())
                while True:
                    try:
                        if restart_browser:
                            try:
                                driver.quit()
                            except Exception:  # The old session is already gone.
                                pass
                            driver = create_driver()
                            login_eldorado(driver)
                            restart_browser = False
                        quantity, source_url = eldorado_quantity(driver, normalize_sku(sku), saved_url)
                        if quantity is None:
                            raise RuntimeError(QUANTITY_NOT_FOUND)
                        break
                    except Exception as error:  # noqa: BLE001 - classified below
                        message = error_text(error)
                        if (QUANTITY_NOT_FOUND_RE.search(message)
                                and quantity_retries < len(QUANTITY_RETRY_DELAYS_SECONDS)):
                            # The page is live but the stock line did not show: reload it.
                            delay = QUANTITY_RETRY_DELAYS_SECONDS[quantity_retries]
                            quantity_retries += 1
                            log.warning(
                                "%s [%s/%s] %s stock not found on the page; reload %s/%s in %ss",
                                prefix, index, total, sku, quantity_retries,
                                len(QUANTITY_RETRY_DELAYS_SECONDS), delay,
                            )
                            time.sleep(delay)
                            continue
                        if retries >= len(RETRY_DELAYS_SECONDS) or not is_retryable(message):
                            raise
                        restart_browser = restart_browser or bool(LOST_BROWSER_RE.search(message))
                        delay = RETRY_DELAYS_SECONDS[retries]
                        retries += 1
                        log.warning(
                            "%s sku=%s temporary error on attempt %s; retrying in %ss: %s",
                            prefix, sku, retries, delay, message,
                        )
                        time.sleep(delay)

                if not dry_run:
                    shopify.set_inventory(location_id, inventory_item["id"], quantity)
                state["quantities"].append(quantity)
                success += 1
                retry_note = f" after {retries + quantity_retries} retries" if retries + quantity_retries else ""
                note = "would update (dry run)" if dry_run else "Inventory updated"
                recorder.item(
                    sku, product["title"], "active" if quantity > 0 else "inactive",
                    (f"{note}; variant is available{retry_note}" if quantity > 0
                     else f"{note} to 0; variant is unavailable{retry_note}"),
                    quantity=quantity, source_url=source_url,
                )
                log.info(
                    "%s [%s/%s] %s qty=%s -> %s%s | %s", prefix, index, total, sku, quantity,
                    "would set (dry run)" if dry_run else "inventory set",
                    retry_note, product["title"],
                )
            except Exception as error:  # noqa: BLE001 - one SKU must not stop the run
                message = error_text(error)
                errors += 1
                if QUANTITY_NOT_FOUND_RE.search(message):
                    # Live page, stock line still missing after reloads: inventory 0,
                    # product status untouched; the next run tries again.
                    state["incomplete"] = True
                    attempts = len(QUANTITY_RETRY_DELAYS_SECONDS) + 1
                    try:
                        if not dry_run:
                            shopify.set_inventory(location_id, inventory_item["id"], 0)
                        message = (
                            f"{message} after {attempts} attempts; inventory "
                            f"{'would be ' if dry_run else ''}set to 0, product status unchanged; "
                            "will retry on the next run"
                        )
                    except Exception as set_error:  # noqa: BLE001
                        message = (f"{message} after {attempts} attempts; setting inventory to 0 "
                                   f"failed: {error_text(set_error)}")
                    recorder.item(sku, product["title"], "error", message,
                                  quantity=0, source_url=saved_url)
                else:
                    if should_draft_for_source_error(message):
                        state["force_draft"] = True
                        state["reasons"].append(f"{sku}: {message}")
                        message = f"{message}; product will be set to DRAFT"
                    else:
                        state["incomplete"] = True
                    recorder.item(sku, product["title"], "error", message)
                log.warning("%s [%s/%s] %s ERROR: %s | %s", prefix, index, total, sku,
                            message, product["title"])

            if index % PROGRESS_EVERY == 0:
                recorder.update(success_count=success, error_count=errors, skipped_count=skipped)
            if index % 25 == 0 or index == total:
                elapsed = time.time() - loop_started
                eta = elapsed / index * (total - index)
                log.info(
                    "%s progress %s/%s (%s%%): updated=%s errors=%s skipped=%s | "
                    "elapsed %s, about %s left | %s",
                    prefix, index, total, index * 100 // total, success, errors, skipped,
                    duration(elapsed), duration(eta), memory_note(),
                )

        log.info("%s step 4/4: setting product status (ACTIVE/DRAFT) for %s products",
                 prefix, len(availability))
        status_counts = {"ACTIVE": 0, "DRAFT": 0, "unchanged": 0}
        for state in availability.values():
            product = state["product"]
            if not state["force_draft"] and (state["incomplete"] or not state["quantities"]):
                status_counts["unchanged"] += 1
                log.info("%s status unchanged for %s: availability check incomplete", prefix, product["title"])
                continue
            status = (
                "DRAFT" if state["force_draft"]
                else "ACTIVE" if any(quantity > 0 for quantity in state["quantities"])
                else "DRAFT"
            )
            reason = f" ({'; '.join(state['reasons'])})" if state["force_draft"] else ""
            status_counts[status] += 1
            if dry_run:
                log.info("%s %s: would set status=%s%s", prefix, product["title"], status, reason)
                continue
            try:
                shopify.set_product_status(product["id"], status)
                log.info("%s %s: status=%s%s", prefix, product["title"], status, reason)
            except Exception as error:  # noqa: BLE001
                errors += 1
                recorder.item(
                    "(product-status)", product["title"], "error",
                    f"Inventory was updated, but product status failed: {error_text(error)}",
                )

        final_status = ("partial" if success else "failed") if errors else "success"
        recorder.update(
            status=final_status, finished_at=utcnow(), success_count=success,
            error_count=errors, skipped_count=skipped,
        )
        log.info(
            "%s FINISHED status=%s updated=%s errors=%s skipped=%s | products: ACTIVE=%s "
            "DRAFT=%s unchanged=%s | took %s",
            prefix, final_status, success, errors, skipped, status_counts["ACTIVE"],
            status_counts["DRAFT"], status_counts["unchanged"], duration(time.time() - started),
        )
        return recorder.id
    except Exception as error:
        recorder.update(
            status="failed", finished_at=utcnow(), error_message=error_text(error),
        )
        log.exception("%s FAILED", prefix)
        raise
    finally:
        if driver:
            try:
                driver.quit()
            except Exception:  # noqa: BLE001
                pass


def scheduled_tick():
    """Runs every 15 minutes; starts a shop whose last real run is old enough."""
    try:
        close_stale_runs()
        for shop in installed_shops():
            if next_sync_at(shop) <= utcnow():
                started, message = start_sync(shop, trigger="scheduled")
                log.info("[scheduler] %s: %s", shop, message)
    except Exception:  # noqa: BLE001
        log.exception("[scheduler] tick failed")


scheduler = BackgroundScheduler(
    executors={"default": ThreadPoolExecutor(max_workers=1)},
    job_defaults={"coalesce": True, "max_instances": 1},
    timezone="UTC",
)


# ---------------------------------------------------------------------------
# HTTP routes
# ---------------------------------------------------------------------------

def bearer_ok():
    return bool(SYNC_SECRET) and secrets.compare_digest(
        request.headers.get("Authorization", ""), f"Bearer {SYNC_SECRET}"
    )


def fmt(value):
    if not value:
        return "—"
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def render_admin(shop, host=""):
    close_stale_runs(shop)
    with db() as connection:
        runs = connection.execute(
            "SELECT * FROM sync_runs WHERE shop = %s ORDER BY started_at DESC LIMIT 10",
            (shop,),
        ).fetchall()
        items = []
        if runs:
            items = connection.execute(
                "SELECT * FROM sync_items WHERE run_id = %s AND status IN ('error', 'skipped') "
                "ORDER BY id LIMIT 500",
                (runs[0]["id"],),
            ).fetchall()
    token = signer.dumps({"shop": shop})
    esc = html.escape
    run_rows = "".join(
        f"<tr><td>{fmt(run['started_at'])}</td><td>{esc(run['trigger'])}"
        f"{' (dry run)' if run['dry_run'] else ''}</td><td><b>{esc(run['status'])}</b></td>"
        f"<td>{run['requested_count']}</td><td>{run['success_count']}</td>"
        f"<td>{run['error_count']}</td><td>{run['skipped_count']}</td>"
        f"<td>{esc(run['error_message'] or '')}</td></tr>"
        for run in runs
    ) or '<tr><td colspan="8">No runs yet</td></tr>'
    item_rows = "".join(
        f"<tr><td>{esc(item['sku'])}</td><td>{esc(item['title'] or '')}</td>"
        f"<td>{esc(item['status'])}</td><td>{esc(item['message'] or '')}</td></tr>"
        for item in items
    ) or '<tr><td colspan="4">No errors in the latest run</td></tr>'
    running = runs and runs[0]["status"] == "running"
    view_url = "/admin/view?" + urlencode({"token": token, "host": host})
    page = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Eldorado inventory sync</title>
<meta name="shopify-api-key" content="{esc(CLIENT_ID)}">
<script src="https://cdn.shopify.com/shopifycloud/app-bridge.js"></script>
{f'<meta http-equiv="refresh" content="15;url={esc(view_url)}">' if running else ''}
<style>
 body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 24px; color: #222; }}
 table {{ border-collapse: collapse; width: 100%; margin: 12px 0 28px; font-size: 13px; }}
 th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #e3e3e3; vertical-align: top; }}
 button {{ padding: 8px 14px; border: 0; border-radius: 6px; background: #303030; color: #fff; cursor: pointer; margin-right: 8px; }}
 button.secondary {{ background: #e3e3e3; color: #222; }}
 .box {{ background: #f6f6f7; padding: 12px 16px; border-radius: 8px; margin-bottom: 16px; }}
</style></head><body>
<h2>Eldorado inventory sync</h2>
<div class="box">
 Shop: <b>{esc(shop)}</b><br>
 Products tagged <b>{esc(SYNC_TAG)}</b> are updated every {SYNC_INTERVAL_HOURS:g} h.
 Prices are not changed.<br>
 Next scheduled run: <b>{fmt(next_sync_at(shop)) if SCHEDULER_ENABLED else 'scheduler disabled'}</b>
</div>
<form method="post" action="/admin/run" style="display:inline">
 <input type="hidden" name="token" value="{esc(token)}">
 <input type="hidden" name="host" value="{esc(host)}">
 <button type="submit" {'disabled' if running else ''}>{'Running…' if running else 'Run sync now'}</button>
 <button type="submit" name="dry_run" value="1" class="secondary" {'disabled' if running else ''}>Dry run (no changes)</button>
</form>
<h3>Latest runs</h3>
<table><tr><th>Started</th><th>Trigger</th><th>Status</th><th>Variants</th><th>Updated</th><th>Errors</th><th>Skipped</th><th>Message</th></tr>
{run_rows}</table>
<h3>Errors and skipped variants of the latest run</h3>
<table><tr><th>SKU</th><th>Product</th><th>Status</th><th>Message</th></tr>{item_rows}</table>
</body></html>"""
    response = make_response(page)
    response.headers["Content-Security-Policy"] = (
        f"frame-ancestors https://{shop} https://admin.shopify.com;"
    )
    return response


@app.get("/")
def home():
    shop_param = request.args.get("shop")
    if not shop_param:
        return jsonify({"app": "Eldorado inventory sync", "status": "running"})
    try:
        shop = normalize_shop(shop_param)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    if not verify_query_hmac(request.args):
        return jsonify({"error": "Open the app from Shopify admin"}), 401
    if not access_token(shop):
        return redirect(f"/install?{urlencode({'shop': shop})}")
    return render_admin(shop, request.args.get("host", ""))


@app.get("/install")
def install():
    if not (CLIENT_ID and API_SECRET and APP_URL):
        return jsonify({"error": "CLIENT_ID, API_SECRET and APP_URL must be configured"}), 500
    try:
        shop = normalize_shop(request.args.get("shop"))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    query = urlencode({
        "client_id": CLIENT_ID,
        "scope": SHOPIFY_SCOPES,
        "redirect_uri": f"{APP_URL}/auth/callback",
        "state": create_oauth_state(shop),
    })
    authorize_url = f"https://{shop}/admin/oauth/authorize?{query}"
    # Inside the Shopify admin iframe the redirect must happen at the top level.
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'></head><body><script>"
        f"window.top.location.href = {json.dumps(authorize_url)};"
        "</script></body></html>"
    )


@app.get("/auth/callback")
def auth_callback():
    try:
        shop = normalize_shop(request.args.get("shop"))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    if not verify_query_hmac(request.args):
        return jsonify({"error": "Invalid Shopify HMAC"}), 401
    if not consume_oauth_state(request.args.get("state", ""), shop):
        return jsonify({"error": "Invalid or expired OAuth state"}), 401
    response = requests.post(
        f"https://{shop}/admin/oauth/access_token",
        json={
            "client_id": CLIENT_ID,
            "client_secret": API_SECRET,
            "code": request.args.get("code", ""),
            "expiring": 1,
        },
        timeout=30,
    )
    if response.status_code != 200:
        log.error("[auth] token exchange failed for %s: %s", shop, response.status_code)
        return jsonify({"error": f"Token exchange failed: {response.status_code}"}), 400
    save_token(shop, response.json())
    log.info("[auth] installed for %s", shop)
    try:
        Shopify(shop).register_uninstall_webhook()
    except Exception:  # noqa: BLE001 - not critical for the sync itself
        log.warning("[auth] could not register app/uninstalled webhook for %s", shop, exc_info=True)
    return redirect(f"https://{shop}/admin/apps/{CLIENT_ID}")


@app.post("/admin/run")
def admin_run():
    try:
        data = signer.loads(request.form.get("token", ""), max_age=6 * 3600)
        shop = normalize_shop(data["shop"])
    except (BadSignature, KeyError, ValueError):
        return jsonify({"error": "Session expired. Reopen the app from Shopify admin."}), 401
    dry_run = request.form.get("dry_run") == "1"
    started, message = start_sync(shop, trigger="manual", dry_run=dry_run)
    log.info("[admin] %s run requested (dry_run=%s): %s", shop, dry_run, message)
    time.sleep(1)
    query = urlencode({"token": request.form.get("token", ""), "host": request.form.get("host", "")})
    return redirect(f"/admin/view?{query}", code=303)


@app.get("/admin/view")
def admin_view():
    try:
        data = signer.loads(request.args.get("token", ""), max_age=6 * 3600)
        shop = normalize_shop(data["shop"])
    except (BadSignature, KeyError, ValueError):
        return jsonify({"error": "Session expired. Reopen the app from Shopify admin."}), 401
    return render_admin(shop, request.args.get("host", ""))


@app.post("/api/sync")
def api_sync():
    """External trigger: Authorization: Bearer <SYNC_SECRET>.
    Body: {"shop": "x.myshopify.com", "dry_run": true, "limit": 5}"""
    if not bearer_ok():
        return jsonify({"error": "Unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    shops = [normalize_shop(payload["shop"])] if payload.get("shop") else installed_shops()
    results = []
    for shop in shops:
        started, message = start_sync(
            shop,
            trigger="api",
            dry_run=bool(payload.get("dry_run", False)),
            limit=payload.get("limit"),
        )
        results.append({"shop": shop, "started": started, "message": message})
    return jsonify({"results": results})


@app.get("/api/status")
def api_status():
    if not bearer_ok():
        return jsonify({"error": "Unauthorized"}), 401
    result = []
    for shop in installed_shops():
        close_stale_runs(shop)
        with db() as connection:
            run = connection.execute(
                "SELECT * FROM sync_runs WHERE shop = %s ORDER BY started_at DESC LIMIT 1",
                (shop,),
            ).fetchone()
        result.append({
            "shop": shop,
            "next_sync_at": next_sync_at(shop).isoformat(),
            "latest_run": {k: (v.isoformat() if isinstance(v, datetime) else v)
                           for k, v in (run or {}).items()},
        })
    return jsonify(result)


@app.get("/api/check-browser")
def api_check_browser():
    """Deployment check: can Chrome start and log in to Eldorado?"""
    if not bearer_ok():
        return jsonify({"error": "Unauthorized"}), 401
    driver = None
    try:
        driver = create_driver()
        version = driver.capabilities.get("browserVersion")
        if request.args.get("login") == "1":
            login_eldorado(driver)
        return jsonify({"chrome": version, "login": request.args.get("login") == "1"})
    except Exception as error:  # noqa: BLE001
        return jsonify({"error": error_text(error)}), 500
    finally:
        if driver:
            driver.quit()


def outbound_network():
    """Public IP/network this server uses for outgoing requests (for Shopify IP allowlists)."""
    result = {}
    for name, url in (("ipv4", "https://api.ipify.org"), ("ipv6", "https://api64.ipify.org")):
        try:
            result[name] = requests.get(url, timeout=10).text.strip()
        except requests.RequestException as error:
            result[name] = f"error: {error.__class__.__name__}"
    try:
        # "org" looks like "AS16509 Amazon.com, Inc." -> network (ASN) for the allowlist.
        info = requests.get("https://ipinfo.io/json", timeout=10).json()
        result["network"] = info.get("org")
        result["asn"] = str(info.get("org") or "").split(" ")[0] or None
        result["country"] = info.get("country")
    except (requests.RequestException, ValueError) as error:
        result["asn"] = f"error: {error.__class__.__name__}"
    return result


def log_outbound_network():
    try:
        log.info("[outbound-ip] %s", json.dumps(outbound_network()))
    except Exception:  # noqa: BLE001 - informational only
        log.warning("[outbound-ip] could not detect outbound IP", exc_info=True)


@app.get("/api/outbound-ip")
def api_outbound_ip():
    if not bearer_ok():
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify(outbound_network())


@app.post("/webhooks/app-uninstalled")
def app_uninstalled():
    if not verify_webhook(request.get_data(), request.headers.get("X-Shopify-Hmac-Sha256", "")):
        return jsonify({"error": "Invalid webhook HMAC"}), 401
    shop = normalize_shop(request.headers.get("X-Shopify-Shop-Domain"))
    delete_shop(shop)
    log.info("[webhook] app uninstalled from %s", shop)
    return "", 204


@app.get("/health")
def health():
    return jsonify({"status": "ok"})


# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------

_started = False


def startup():
    global _started
    if _started:
        return
    _started = True
    init_db()
    close_stale_runs()
    if SCHEDULER_ENABLED:
        scheduler.add_job(
            scheduled_tick, "interval", minutes=15, id="eldorado-sync",
            next_run_time=utcnow() + timedelta(minutes=1), replace_existing=True,
        )
        scheduler.start()
        log.info("[scheduler] started; interval %s h", SYNC_INTERVAL_HOURS)


# Printed to the service logs so the Shopify IP allowlist can be filled in.
threading.Thread(target=log_outbound_network, name="outbound-ip", daemon=True).start()

if DATABASE_URL:
    startup()
else:
    log.warning(
        "[config] DATABASE_URL is not set: the database, OAuth install and the "
        "scheduler are disabled. Add DATABASE_URL to the service environment."
    )

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=False)
