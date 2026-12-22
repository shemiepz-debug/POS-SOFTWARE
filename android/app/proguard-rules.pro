# WebView + JS bridge: keep the methods JavaScript calls into, otherwise R8 can strip them
-keepclassmembers class kw.postracker.MainActivity$Bridge {
    public *;
}
-keep class kw.postracker.MainActivity$Bridge { *; }
-keepattributes JavascriptInterface
-keepattributes *Annotation*
