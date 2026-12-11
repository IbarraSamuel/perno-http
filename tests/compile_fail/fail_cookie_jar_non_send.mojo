from perno_http import Extensions
from perno_http.spi import CookieJar


def main():
    var ext = Extensions()
    _ = ext.insert(CookieJar())
