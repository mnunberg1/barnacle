// Load for the client app (the goat exchange). Each virtual user (VU) is one of three kinds of
// visitor, by its number: of every 7 VUs, 3 browse, 2 trade and 2 read reports.
//   browse  - anonymous: home page, catalogue with filters, goats, breeds, search
//   trade   - logged-in keepers: their herd and offers, make offers, accept some
//   reports - the leaderboard, top traders and stats pages
// The scenario is externally controlled: it starts with VUS virtual users, and
// `k6 pause`, `k6 resume` and `k6 scale --vus N` change it while it runs. Every
// request is tagged with a page name, so the dashboards show latency per page.
import http from "k6/http";
import { check, sleep } from "k6";

const BASE = __ENV.APP || "http://client-app:8000";
const GOATS = 100000;
const USERS = 100;
const BREEDS = ["alpine", "angora", "boer", "kiko", "lamancha", "nigerian-dwarf", "anglo-nubian", "oberhasli",
                "pygmy", "saanen", "toggenburg", "savanna", "spanish", "damascus", "beetal"];
const PURPOSES = ["dairy", "meat", "fiber", "pet"];
const SORTS = ["newest", "price", "-price", "distance", "youngest"];
const KMS = [50, 100, 200, 300];
const WORDS = ["escape artist", "friendly", "milky", "halter trained", "good with children", "herd queen"];

export const options = {
  scenarios: {
    load: { executor: "externally-controlled", vus: Number(__ENV.VUS || 7), maxVUs: 100, duration: __ENV.DURATION || "24h" },
  },
  summaryTrendStats: ["avg", "med", "p(95)", "max"],
};

export default function () {
  const kind = (__VU - 1) % 7;
  if (kind <= 1) {
    reports();
  } else if (kind <= 3) {
    trade();
  } else {
    browse();
  }
}

const pick = (a) => a[Math.floor(Math.random() * a.length)];
const tag = () => "G" + String(1 + Math.floor(Math.random() * GOATS)).padStart(6, "0");
const get = (path, name) => http.get(BASE + path, { tags: { name } });

function csrf(res) {
  const m = res.body && res.body.match(/name="csrfmiddlewaretoken" value="([^"]+)"/);
  return m ? m[1] : "";
}

export function browse() {
  get("/", "home");
  get(`/goats/?breed=${pick(BREEDS)}&sort=${pick(SORTS)}&max_km=${pick(KMS)}`, "catalogue");
  get(`/goats/${tag()}/`, "goat");
  get(`/breeds/${pick(BREEDS)}/`, "breed");
  get(`/breeds/${pick(BREEDS)}/`, "breed");
  get(`/search/?q=${encodeURIComponent(pick(WORDS))}`, "search");
  get(`/u/goatfan${2 + Math.floor(Math.random() * (USERS - 1))}/`, "keeper");
  sleep(1);
}

export function trade() {
  const jar = http.cookieJar();
  jar.clear(BASE);
  const user = `goatfan${2 + Math.floor(Math.random() * (USERS - 1))}`;
  const form = get("/login/", "login");
  const res = http.post(BASE + "/login/", { csrfmiddlewaretoken: csrf(form), username: user, password: "goats" },
                        { headers: { Referer: BASE + "/login/" }, tags: { name: "login" } });
  check(res, { "logged in": (r) => r.status === 200 && r.url.indexOf("/login/") < 0 });

  for (let i = 0; i < 5; i++) {
    get("/herd/", "herd");
    const page = get(`/goats/${tag()}/`, "goat");
    if (page.body && page.body.indexOf("Make an offer") >= 0) {
      http.post(page.url + "offer/",
                { csrfmiddlewaretoken: csrf(page), amount: String(100 + Math.floor(Math.random() * 900)),
                  message: "Would love this one" },
                { headers: { Referer: page.url }, tags: { name: "offer" } });
    }
    const offers = get("/offers/", "offers");
    const accept = offers.body && offers.body.match(/action="(\/offers\/\d+\/accept\/)"/);
    if (accept && Math.random() < 0.3) {
      http.post(BASE + accept[1], { csrfmiddlewaretoken: csrf(offers) },
                { headers: { Referer: BASE + "/offers/" }, tags: { name: "accept" } });
    }
    sleep(1);
  }
}

export function reports() {
  get("/reports/leaderboard/", "leaderboard");
  get("/reports/traders/", "traders");
  get(`/reports/breeds/${pick(BREEDS)}/`, "breed-stats");
  get(`/reports/purpose/${pick(PURPOSES)}/`, "purpose");
  get("/reports/regions/", "regions");
  get("/reports/origins/", "origins");
  get("/reports/ratings/", "ratings");
  get("/reports/prices/", "prices");
  sleep(1);
}
