## Run health
  low         scan=1 captures={'captured': 59, 'error': 3} forms=17 params=10
  medium      scan=1 captures={'captured': 60, 'error': 3} forms=17 params=10
  high        scan=1 captures={'captured': 60, 'error': 3} forms=13 params=10
  impossible  scan=1 captures={'captured': 59, 'error': 3} forms=14 params=10

## Module x level (OKn = expected playbook at rank n, -- = fired wrong, none = silent)
  module         low          medium       high         impossible    verdict
  ---------------------------------------------------------------------------
  brute          none         none         none         none          
  exec           OK1          OK1          OK1          OK1           
  csrf           none         none         none         none          
  fi             OK1          OK1          OK1          OK1           
  upload         OK1          OK1          OK1          OK1           
  captcha        none         none         none         none          
  sqli           OK1          none         none         OK1           
  sqli_blind     OK1          none         none         OK1           
  weak_id        none         none         none         none          
  xss_d          none         none         none         none          
  xss_r          none         none         none         none          
  xss_s          OK1          OK1          OK1          OK1           
  csp            --           --           none         none          
  javascript     --           --           --           none          
  authbypass     none         none         none         none          
  open_redirect  OK1          OK1          OK1          OK1           
  cryptography   none         --           --           --            

## Totals (absent modules excluded from the denominator)
  low         hit= 7/17 (41%)  absent=0
  medium      hit= 5/17 (29%)  absent=0
  high        hit= 5/17 (29%)  absent=0
  impossible  hit= 7/17 (41%)  absent=0
