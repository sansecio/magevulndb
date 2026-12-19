# Magento Vulnerability Database

Browse known vulnerabilities in [Magento 1 extensions](m1/) and [Magento 2 extensions](m2/). Each YAML file lists the advisories for one module and the versions they affect. See [why we track third-party modules](https://sansec.io/research/magento-module-blacklist).

![n98-magerun dev:module:security](https://buq.eu/screenshots/kUOyTTWeDIUXUrGU1kqAmqu5.png)

# Advisory data

Use the module name from `registration.php` or the Magento configuration to find the file. For example, [Amasty_Mostviewed](m2/Amasty_Mostviewed.yaml) lists `amasty/mostviewed` as its Composer package and `<2.26.3` as the affected range.

The [Magento 1 CSV](magento1-vulnerable-extensions.csv) and [Magento 2 CSV](magento2-vulnerable-extensions.csv) are frozen for compatibility. They receive no new advisories or corrections. Upgrade eComscan to a version that reads the JSON feed for current detections.

# Context

Magento is an attractive target for payment skimmers and the number of attacks has increased steadily since 2015. In 2018, attackers shifted from Magento core exploits (eg, Shoplift, brute force attacks on admin passwords) to [3rd party software components](https://gwillem.gitlab.io/2018/10/23/magecart-extension-0days/). This poses a practical problem: there is no central place where one can (programmatically) find out whether a particular module version has known security issues. This repository solves that!

# Legacy CSV tools

The Magerun plugins and the standalone command below still use the frozen CSVs. A clean result does not rule out vulnerabilities disclosed after the switch to YAML.

### Magerun module

1. [Install n98-magerun](https://github.com/netz98/n98-magerun) for Magento 1 or Magento 2.
2. Install the Magento Vulnerability Database plugin:
For Magento 1:
```
mkdir -p ~/.n98-magerun/modules
cd ~/.n98-magerun/modules
git clone https://github.com/sansecio/magevulndb.git
```
For Magento 2:
```
mkdir -p ~/.n98-magerun2/modules
cd ~/.n98-magerun2/modules
git clone https://github.com/sansecio/magevulndb.git
```


3. Scan your Magento install:
```
n98-magerun.phar dev:module:security
```

You can also use the `-q` flag to limit output to findings only.
```
n98-magerun.phar dev:module:security -q
```

You can check the exit code, for example to fail a build when a vulnerable module is detected:

* exit code `0`: no known vulnerabilities found
* exit code `1`: known vulnerabilities found
* exit code `2`: vulnerability data could not be loaded

### No magerun installed under Magento 1?

To quickly check a Magento installation for vulnerable modules, run this command in SSH **at your Magento 1 site root**:

    php -r 'require_once("app/Mage.php");Mage::app();$config=Mage::getConfig()->getNode()->modules;$found=array();$list=fopen("https://raw.githubusercontent.com/gwillem/magevulndb/master/magento1-vulnerable-extensions.csv","r");while($list&&list($name,$version)=list($row["module"],$row["fixed_in"],,$row["reference"],$row["update"])=fgetcsv($list)){if(isset($name,$version,$config->{$name},$config->{$name}->version)&&(empty($version)||version_compare($config->{$name}->version,$version,"<"))){$found[]=$row;}}if($found){echo "Found possible vulnerable modules: ".print_r($found,1);}else{echo "No known vulnerable modules detected.";}'

You can check the exit code, for example to fail a build when a vulnerable module is detected:

* exit code `0`: no known vulnerabilities found
* exit code `1`: known vulnerabilities found

This script only works under Magento 1. For Magento 2, use Magerun instead.

# Contributing

Submit public advisories as YAML. Add each issue to `advisories` in `m1/<Module_Name>.yaml` or `m2/<Module_Name>.yaml`. Keep the filename and module name identical, including case. See the [schema](schema/module.schema.json) and [XTENTO example](m2/Xtento_PdfCustomizer.yaml).

- Omit `id` for new advisories. Give each issue in a module a distinct title. Sansec generates a UUIDv5 from the platform (`m1` or `m2`), module name and title. Case matters. Extra whitespace in the title does not.
- Keep any existing `id`. Before you change the title or move a published advisory to another module or platform, copy its UUID from the JSON feed into `id`. If you cannot access the feed, recover the UUID from the original values with `python3 scripts/advisory_id.py m2 Vendor_Module 'Original advisory title'`.
- Use the public advisory date for `published`. Imported CSV entries use their first listing date.
- Record the CVE ID in `cve` and the GitHub Security Advisory ID in `ghsa` when available. Both can apply to the same issue. The `cvss` vector describes severity, not identity. See [MageOS_PageBuilderTemplateImportExport](m2/MageOS_PageBuilderTemplateImportExport.yaml).
- Cite a verifiable source in `reference` or name the researcher in `credit`. Set `known_exploited: true` only with evidence of exploitation.
- Use `affected` for vulnerable versions. If version 1.2.4 fixes the issue, use `'<1.2.4'`. If the latest release is 1.2.3 and no fix is available, use `'<=1.2.3'`. Avoid `'*'` because it also matches future releases.
- Join comparisons (`<`, `<=`, `=`, `>=`, `>`) with `,` for AND or `||` for OR. For example, `'>=4.0,<4.4.2 || <3.5.9'`.
- Supply a full CVSS 3.1 or 4.0 vector when available. For `PR:L`, specify `access: customer`, `admin` or `integration`. Omit `access` for `PR:N` and `PR:H`.
- Without a vector, use the published severity or assess the impact from the cited source. Omit `severity` when unknown. Do not assign a CVSS score of zero to an unknown issue.
- List only verified Composer package names. Set `unconfirmed: true` if you cannot verify the registered module name.
- In case of admin URL disclosure: the issue is not fixed by disabling the [security compatibility mode](https://magento.stackexchange.com/questions/88435/admin-routing-compatibility-mode-for-extensions-enable-or-disable)

Notify the vendor privately before disclosure. If no immediate abuse is likely, allow 30 days for a patch and release statement. Keep unpublished details out of GitHub and the repository history.

# FAQ

### Why a new repository?

There are many good initiatives already, however they either lack a simple web GUI, are too complicated to maintain or do not cover all extensions out there. For Magento 2, there is already excellent support via composer, please refer to [Roave's SecurityAdvisories](https://github.com/Roave/SecurityAdvisories) for automated composer integration. Still, Roave's approach requires you to run a composer command to check for new updates. With this Magerun command, you can leave the composer files untouched. Obviously, it also works on Magento 1 and 2 installs that are not managed by composer at all.

### What if a module has multiple security issues over time?

Give each issue its own title and affected versions. Check all matching advisories before choosing an upgrade.

### What about modules that are known under several names?

The name as registered in the code (and output by `n98-magerun dev:module:list`) is leading. If a module is known under several (code) names, then we should create duplicate entries, so that automated tools will not ignore such an entry.

### What if I don't know the module name?

Record the observed request paths in `uri` under `_unknown.yaml` for the relevant platform. Use `module: '?'` until you identify the module. Scanners skip these entries for version checks.

### There are multiple sources, which should I use?

If the vendor has issued a security statement, that should be leading. Otherwise, a statement by a security researcher (Blog/Twitter) can be used. If a vendor has issued a statement that is false or misleading, an independent statement should take precedence. 

### How do I record request paths?

List each path separately under `uri` so log analysis tools can match requests to the vulnerable code.

### What if the vendor does not update the version number?

Use `version_scheme: nonstandard` when version checks cannot distinguish vulnerable installations from patched ones. See [Mirasvit Helpdesk](m1/Mirasvit_Helpdesk.yaml).

# Acknowledgements

These Magento/security professionals have contributed valuable research and code:

- Ryan Hoerr - ParadoxLabs
- Peter O'Callaghan
- Max Chadwick - Something Digital
- Jeroen Vermeulen - MageHost.pro
- Roland Walraven - MageHost.pro
- Martin Pachol - MageMojo
- Jisse Reitsma - Yireo
- [Niko Granö](https://xn--gran-8qa.fi) - [Lamia.fi](https://lamia.fi/en/)
- Martien Mortiaux - [AlterWeb.nl](https://www.alterweb.nl/)

# License

The information and code of this repository is provided free of charge, without warranty or assumed liability of any kind. Merchants and development agencies are free to use this data to assess their own stores. It is not allowed to use or include this data in commercial products or offerings. 

# Contact

[info@sansec.io](mailto:info@sansec.io?subject=magevulndb)
