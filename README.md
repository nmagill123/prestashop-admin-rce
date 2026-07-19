# prestashop-admin-rce
PoC of getting an RCE on Prestashop with admin credentials


### Disclosure notes
I did reach out to maintainers of PrestaShop (who could care less), and they told me that the vulnerability was acceptable as usage since the admin of a prestashop website could upload php scripts. This makes somewhat sense (bad design), but in the 9.x they attempted to stop this behavior by adding a htaccess file to where modules are being uploaded. This can be bypassed (somewhat laughably) by just overwriting the htaccess file. 

### Mitigation
Do not use prestashop. If you have to ensure your admin credentials are secure, your reverse proxy has explicit rules for certain paths, and that your php config does not allow dangerous funcitons. 
