"""An authenticated browser used by dashboard HTTP tests."""
from http.cookiejar import CookieJar
from urllib.request import build_opener, HTTPCookieProcessor
from cehgate.dashboard import connect
from cehgate.login import set_password

def signed_in(base, database):
    password = "temporary-test-password"
    with connect(database) as db:
        set_password(db, password)
    browser = build_opener(HTTPCookieProcessor(CookieJar()))
    browser.open(base+"/login", data=("password="+password).encode()).close()
    return browser
