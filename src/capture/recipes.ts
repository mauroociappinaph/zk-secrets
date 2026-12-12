/**
 * Login recipes for `zks capture login --recipe NAME`: the non-secret flags of a known login form.
 * Explicit flags always win. verified:false means the selectors come from the site's public
 * documentation and have not been confirmed on a real run yet.
 */
export interface LoginRecipe {
  /** null: the site lives on the user's own host, so --origin is required. */
  origin: string | null;
  /** null: the login form is served at the origin itself (`<origin>/`). */
  url: string | null;
  userSelector: string;
  passwordSelector: string;
  submitSelector: string;
  successSelector: string | null;
  requiresOrigin: boolean;
  verified: boolean;
}

export const LOGIN_RECIPES: Record<string, LoginRecipe> = {
  // Form checked on the live page on 2026-12-11 (portal.hostgator.com/login redirects here, which
  // the old recipe reported as login_redirected). Still verified:false: no real login was run.
  hostgator: {
    origin: "https://www.hostgator.com",
    url: "https://www.hostgator.com/my-account/login",
    userSelector: "#userLoginName",
    passwordSelector: "#password",
    submitSelector: "button[type=submit]",
    successSelector: null,
    requiresOrigin: false,
    verified: false,
  },
  github: {
    origin: "https://github.com",
    url: "https://github.com/login",
    userSelector: "#login_field",
    passwordSelector: "#password",
    submitSelector: "input[type=submit]",
    successSelector: null,
    requiresOrigin: false,
    verified: false,
  },
  vercel: {
    origin: "https://vercel.com",
    url: "https://vercel.com/login",
    userSelector: "input[name=email]",
    passwordSelector: "input[name=password]",
    submitSelector: "button[type=submit]",
    successSelector: null,
    requiresOrigin: false,
    verified: false,
  },
  railway: {
    origin: "https://railway.com",
    url: "https://railway.com/login",
    userSelector: "input[name=email]",
    passwordSelector: "input[name=password]",
    submitSelector: "button[type=submit]",
    successSelector: null,
    requiresOrigin: false,
    verified: false,
  },
  supabase: {
    origin: "https://supabase.com",
    url: "https://supabase.com/dashboard/sign-in",
    userSelector: "input[type=email]",
    passwordSelector: "input[type=password]",
    submitSelector: "button[type=submit]",
    successSelector: null,
    requiresOrigin: false,
    verified: false,
  },
  netlify: {
    origin: "https://app.netlify.com",
    url: "https://app.netlify.com/login",
    userSelector: "input[name=email]",
    passwordSelector: "input[name=password]",
    submitSelector: "button[type=submit]",
    successSelector: null,
    requiresOrigin: false,
    verified: false,
  },
  cloudflare: {
    origin: "https://dash.cloudflare.com",
    url: "https://dash.cloudflare.com/login",
    userSelector: "input[name=email]",
    passwordSelector: "input[name=password]",
    submitSelector: "button[type=submit]",
    successSelector: null,
    requiresOrigin: false,
    verified: false,
  },
  cpanel: {
    origin: null,
    url: null,
    userSelector: "#user",
    passwordSelector: "#pass",
    submitSelector: "#login_submit",
    successSelector: null,
    requiresOrigin: true,
    verified: false,
  },
  // hPanel. Selectors are a best effort: the form could not be inspected on 2026-12-11 (the page
  // answers 403 to non-browser clients and the owner's browser was already signed in). A successful
  // login lands on https://hpanel.hostinger.com, another origin, which capture login reports as
  // login_redirected: recipes have no allowed landing origin yet (odd/tasks/zks-hostinger.md L4).
  hostinger: {
    origin: "https://auth.hostinger.com",
    url: "https://auth.hostinger.com/login",
    userSelector: "input[type=email]",
    passwordSelector: "input[type=password]",
    submitSelector: "button[type=submit]",
    successSelector: null,
    requiresOrigin: false,
    verified: false,
  },
};

/** The recipe of that exact name, or null; never a prototype key. */
export function loginRecipe(name: string): LoginRecipe | null {
  return Object.hasOwn(LOGIN_RECIPES, name) ? (LOGIN_RECIPES[name] as LoginRecipe) : null;
}
