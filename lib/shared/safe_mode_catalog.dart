/// Canonical Hardware Safe-Mode vendor & sensitive-label catalog shared across
/// mobile NetworkPolicy, Desktop Bridge / CLI `BridgeHostEnricher`, and HTML5/PDF reports.
///
/// Developed by Patrick Matthews | ASAI (Affinity Smart AI), affinitysmartai.co.uk
library;

/// Single source of truth for Hardware Safe-Mode printer & payment/EPOS signatures.
class SafeModeCatalog {
  const SafeModeCatalog._();

  /// Dedicated printer manufacturers protected automatically on discovery.
  static const List<String> printerVendorKeywords = <String>[
    'seiko epson',
    'epson',
    'star micronics',
    'zebra technologies',
    'citizen systems',
    'bixolon',
    'brother industries',
    'kyocera',
    'ricoh',
    'xerox',
    'lexmark',
    'konica minolta',
    'toshiba tec',
    'canon',
    'oki electric',
    'sato corporation',
    'pantum',
    'dymo',
  ];

  /// Multi-product OEMs (laptops + printers): classified as printer only with printer ports/names.
  static const List<String> hpVendorKeywords = <String>[
    'hp inc',
    'hewlett-packard',
    'hewlett packard',
  ];

  /// Payment terminal & EPOS vendors permanently shielded by Hardware Safe-Mode.
  static const List<String> paymentVendorKeywords = <String>[
    'ingenico',
    'verifone',
    'pax technology',
    'pax computer',
    'castles technology',
    'newland',
    'sumup',
    'sunmi',
    'spire payments',
    'worldline',
    'elo touch',
  ];

  /// Dedicated printer + EPOS vendor keywords (excluding multi-product HP OEMs).
  static const List<String> dedicatedSafeModeVendors = <String>[
    ...printerVendorKeywords,
    ...paymentVendorKeywords,
  ];

  /// Additional model/brand tokens used when classifying unverified bridge hostnames or labels.
  static const List<String> bridgeExtraSensitiveLabelKeywords = <String>[
    'zebra',
    'brother',
    'citizen',
    'munbyn',
    'rongta',
    'xprinter',
    'rollo',
    'sato',
    'tsc ',
    'honeywell',
    'intermec',
    'datamax',
    'laserjet',
    'officejet',
    'deskjet',
    'pixma',
    'ecosys',
    'konica',
    'oki ',
    'sharp',
    'pax ',
    'zettle',
    'worldpay',
    'clover',
    'square',
    'castles',
    'mypos',
    'dojo',
    'vivawallet',
    'nayax',
    'cantaloupe',
  ];

  /// Word-boundary regex for short/ambiguous brand tokens so hyphenated/dotted hostnames
  /// (e.g. `PAX-A920`, `OKI-B432dn`, `TSC-TE200`, `Canon-MF645C`) match reliably while
  /// unrelated substrings (`Canonical`, `csharp`, `foursquare`, `satoshi`) never false-match.
  static final RegExp _boundarySensitiveTokenPattern = RegExp(
    r'\b(?:canon|brother|sato|tsc|oki|sharp|pax|clover|square|dojo|zebra|citizen|castles|honeywell|intermec|datamax|munbyn|rongta|xprinter|rollo|laserjet|officejet|deskjet|pixma|ecosys|konica|zettle|worldpay|mypos|vivawallet|nayax|cantaloupe)\b',
    caseSensitive: false,
  );

  /// Dedicated vendor keywords safe for substring matching (excluding short `canon` handled via word boundary).
  static const List<String> _substringSafeVendors = <String>[
    'seiko epson',
    'epson',
    'star micronics',
    'zebra technologies',
    'citizen systems',
    'bixolon',
    'brother industries',
    'kyocera',
    'ricoh',
    'xerox',
    'lexmark',
    'konica minolta',
    'toshiba tec',
    'oki electric',
    'sato corporation',
    'pantum',
    'dymo',
    ...paymentVendorKeywords,
  ];

  static final RegExp _canonWordPattern = RegExp(r'\bcanon\b', caseSensitive: false);

  /// True when an IEEE OUI [vendor] string matches a dedicated Safe-Mode printer/EPOS vendor
  /// (using word boundaries for `canon` so `Canonical` Linux hosts are never false-matched).
  static bool matchesDedicatedVendor(String vendor) {
    final lower = vendor.trim().toLowerCase();
    if (lower.isEmpty) return false;
    for (final sig in _substringSafeVendors) {
      if (lower.contains(sig)) return true;
    }
    return _canonWordPattern.hasMatch(lower);
  }

  /// True when an IEEE OUI [vendor] string matches a dedicated Safe-Mode printer vendor.
  static bool matchesPrinterVendor(String vendor) {
    final lower = vendor.trim().toLowerCase();
    if (lower.isEmpty) return false;
    for (final sig in printerVendorKeywords) {
      if (sig == 'canon') {
        if (_canonWordPattern.hasMatch(lower)) return true;
      } else if (lower.contains(sig)) {
        return true;
      }
    }
    return false;
  }

  /// True when [text] (vendor or hostname) matches any Safe-Mode printer/EPOS signature.
  static bool isSensitiveBridgeLabel(String text) {
    final lower = text.trim().toLowerCase();
    if (lower.isEmpty) return false;
    for (final sig in _substringSafeVendors) {
      if (lower.contains(sig)) return true;
    }
    return _boundarySensitiveTokenPattern.hasMatch(lower);
  }
}
