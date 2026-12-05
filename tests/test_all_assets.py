from basctool.intel import Resolution


def _cdn(ctx):
    ctx.resolutions["cdn.example.com"] = Resolution("cdn.example.com", ["104.16.1.1"], ["x.cdn.cloudflare.net"],
                                                    {"104.16.1.1"}, "CNAME -> Cloudflare")
    ctx.resolutions["old.example.com"] = Resolution("old.example.com", ["192.0.2.50"])


async def test_default_mode_skips_cdn(make_ctx):
    ctx = make_ctx("example.com\n!old.example.com\n")
    _cdn(ctx)
    assert not (await ctx.decide("cdn.example.com")).allowed
    ok, rejected = await ctx.scannable_ips("cdn.example.com")
    assert ok == [] and "third-party" in rejected["104.16.1.1"]
    await ctx.net.close()


async def test_all_assets_scans_cdn_but_not_exclusions(make_ctx):
    ctx = make_ctx("example.com\n198.51.100.0/24\n!old.example.com\n", all_assets=True)
    _cdn(ctx)
    assert (await ctx.decide("cdn.example.com")).allowed
    assert (await ctx.may_http("cdn.example.com"))[0]
    ok, _ = await ctx.scannable_ips("cdn.example.com")
    assert ok == ["104.16.1.1"]  # CDN IP and outside listed range, still scanned in all-assets
    assert not (await ctx.decide("old.example.com")).allowed  # exclusion always wins
    ok, rejected = await ctx.scannable_ips("old.example.com")
    assert ok == [] and rejected
    await ctx.net.close()
