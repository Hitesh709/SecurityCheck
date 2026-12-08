# ruff: noqa: I001
import plistlib

import pytest

from app.mobile_checks import analyze_mobile_config
from app.models import CheckStatus


ANDROID_NS = "http://schemas.android.com/apk/res/android"


def test_android_manifest_flags_debug_cleartext_backup_and_exported_component():
    manifest = f"""<manifest xmlns:android="{ANDROID_NS}">
      <application android:debuggable="true" android:allowBackup="true"
                   android:usesCleartextTraffic="true">
        <activity android:name=".MainActivity" android:exported="true" />
      </application>
    </manifest>"""
    results = {result.check_id: result for result in analyze_mobile_config("AndroidManifest.xml", manifest)}
    assert results["MOB-077"].status == CheckStatus.FAIL
    assert results["MOB-078"].status == CheckStatus.FAIL
    assert results["MOB-079"].status == CheckStatus.FAIL
    assert results["MOB-080"].status == CheckStatus.FAIL
    assert results["MOB-081"].status == CheckStatus.NOT_APPLICABLE


def test_android_manifest_safe_values_pass():
    manifest = f"""<manifest xmlns:android="{ANDROID_NS}">
      <application android:debuggable="false" android:allowBackup="false"
                   android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity" android:exported="true"
                  android:permission="com.example.APP_ACCESS" />
      </application>
    </manifest>"""
    results = {result.check_id: result for result in analyze_mobile_config("AndroidManifest.xml", manifest)}
    for check_id in ("MOB-077", "MOB-078", "MOB-079", "MOB-080"):
        assert results[check_id].status == CheckStatus.PASS


def test_ios_info_plist_flags_ats_exceptions_and_document_sharing():
    info = {
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSAllowsArbitraryLoadsInWebContent": True,
            "NSExceptionDomains": {
                "legacy.example": {"NSExceptionAllowsInsecureHTTPLoads": True}
            },
        },
        "UIFileSharingEnabled": True,
    }
    content = plistlib.dumps(info, fmt=plistlib.FMT_XML).decode()
    results = {result.check_id: result for result in analyze_mobile_config("Info.plist", content)}
    for check_id in ("MOB-081", "MOB-082", "MOB-083", "MOB-084"):
        assert results[check_id].status == CheckStatus.FAIL
    assert results["MOB-077"].status == CheckStatus.NOT_APPLICABLE


def test_rejects_unknown_file_and_malformed_manifest():
    with pytest.raises(ValueError):
        analyze_mobile_config("app.apk", "not an apk")
    with pytest.raises(ValueError):
        analyze_mobile_config("AndroidManifest.xml", "<manifest>")
