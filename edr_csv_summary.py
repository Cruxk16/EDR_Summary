# import statements
import csv 

# load in csv data

## api integration for dynamic results
alerts_dict={
    'Classification':{},
    'Severity':{},
    'Analyst Verdict':{},
    'Mitigation Result':{},
    'Analytics Category':{},
    'Asset Subcategory':{},
    'Asset OS Type':{}
}

total_alerts = 2461

with open(r"EDR_Summary/alerts.csv","r") as csvfile:
    myfile = csv.DictReader(csvfile)
    for row in myfile:
        classification = row['Classification']
        alerts_dict['Classification'][classification] = alerts_dict['Classification'].get(classification,0) + 1 
     
        severity = row['Severity']
        alerts_dict['Severity'][severity] = alerts_dict['Severity'].get(severity,0) + 1

        analyst_verdict = row['Analyst Verdict']
        alerts_dict['Analyst Verdict'][analyst_verdict] = alerts_dict['Analyst Verdict'].get(analyst_verdict,0) + 1
        
        mitigation = row['Mitigation Result']
        alerts_dict['Mitigation Result'][mitigation] = alerts_dict['Mitigation Result'].get(mitigation,0) + 1
 
        analyst_category = row['Analytics Category']
        alerts_dict['Analytics Category'][analyst_category] = alerts_dict['Analytics Category'].get(analyst_category,0) + 1 

        asset_sub_category = row['Asset Subcategory']
        alerts_dict['Asset Subcategory'][asset_sub_category]= alerts_dict['Asset Subcategory'].get(asset_sub_category,0) + 1

        os_type = row['Asset OS Type']  
        alerts_dict['Asset OS Type'][os_type] = alerts_dict['Asset OS Type'].get(os_type,0) + 1

# create fucntion asking user what thet want
def user_selection():
    while True:
        print("What would you like to view?")
        print("a) Classification b) Severity c) Analyst Verdict d) Mitigation Result e) Analytics Category f) Device Type g) OS Type")
        selec = input("> ")
        selec = selec.lower()
        match selec:
            case 'a':
                while True:
                    print("Choose your Classification: a) Malware b) Ransomware c) Unknown d) Packed e) Cryptominer f) PUA g) Exploit h) Hacktool i) Spyware")
                    usr_input = input("> ")
                    usr_input = usr_input.lower()
                    match usr_input:
                        case 'a'|'b'|'c'|'d'|'e'|'f'|'g'|'h'|'i':
                            return 'Classification', usr_input
                        case _:
                            print("Not an option")
            case 'b':
                while True:
                    print("Choose your Severity  a) Critical b) High c) Medium d) Low")
                    usr_input = input("> ")
                    usr_input = usr_input.lower()
                    match usr_input:
                        case 'a'|'b'|'c'|'d':
                            return 'Severity', usr_input
                        case _:
                            print("Not an option")
            case 'c':
                while True:
                    print("Choose your verdict a) False Positive Benign b) False Positive, Suspicious c) False Positive System Error d) False Positive Undefined e) True Positive Benign f) True Positive, Suspicious g) True Positive Exploitation Tools h) True Positive Malware i) True Positive Phishing Attack j) True Positive PUA Adware k) True Positive Undefined l) Undefined")
                    usr_input = input("> ")
                    usr_input = usr_input.lower()
                    match usr_input:
                        case 'a'|'b'|'c'|'d'|'e'|'f'|'g'|'h'|'i'|'j'|'k'|'l':
                            return 'Analyst Verdict', usr_input
                        case _:
                            print("Not an option")
            case 'd':
                while True:
                    print("Choose your Mitigation Result  a) Benign b) Mitigated c) Unmitigated ")
                    usr_input = input("> ")
                    usr_input = usr_input.lower()
                    match usr_input:
                        case 'a'|'b'|'c':
                            return 'Mitigation Result', usr_input
                        case _:
                            print("Not an option")
            case 'e':
                while True:
                    print("Choose your Category a) Anti Exploitation / Fileless b) Behavioral AI c) Documents, Scripts d) Driver Blocking e) Intrusion Detection f) Lateral Movement g) Manual h) On-Write Static AI i) On-Write Static AI - Suspicious j) Reputation k) User-Defined Blocklist")
                    usr_input = input("> ")
                    usr_input = usr_input.lower()
                    match usr_input:
                        case 'a'|'b'|'c'|'d'|'e'|'f'|'g'|'h'|'i'|'j'|'k':
                            return 'Analytics Category', usr_input
                        case _:
                            print("Not an option")
            case 'f':
                while True:
                    print("Choose your Device Type  a) Desktop b) Laptop c) Other Server d) Virtual Machine")
                    usr_input = input("> ")
                    usr_input = usr_input.lower()
                    match usr_input:
                        case 'a'|'b'|'c'|'d':
                            return 'Assest Subcategory', usr_input
                        case _:
                            print("Not an option")
            case 'g':
                while True:
                    print("Choose your OS Type  a) - b) Linux c) macOS d) Unknown e) Windows")
                    usr_input = input("> ")
                    usr_input = usr_input.lower()
                    match usr_input:
                        case 'a'|'b'|'c'|'d'|'e':
                            return 'Asset OS Type', usr_input
                        case _:
                            print("Not an option")
            case _:
                print("Not an option")


#create function that maps user input to the correct value 
def alert_mappings(alerts,category,choice):
    classification_mapping = {'a':'Malware','b':'Ransomware','c':'Unknown','d':'Packed','e':'Cryptominer','f':'PUA','g':'Exploit','h':'Hacktool','i':'Spyware'}
    severity_mapping = {'a':'Critical','b':'High','c':'Medium','d':'Low'}
    analyst_verdict_mapping = {'a':'False Positive Benign','b':'False Positive, Suspicious','c':'False Positive System Error','d':'False Positive Undefined','e':'True Positive Benign','f':'True Positive, Suspicious','g':'True Positive Exploitation Tools','h':'True Positive Malware','i':'True Positive Phishing Attack','j':'True Positive PUA Adware','k':'True Positive Undefined','l':'Undefined'}
    mitigation_mapping = {'a':'Benign','b':'Mitigated','c':'Unmitigated'}
    analytics_mapping = {'a':'Anti Exploitation / Fileless','b':'Behavioral AI','c':'Documents, Scripts','d':'Driver Blocking','e':'Intrusion Detection','f':'Lateral Movement','g':'Manual','h':'On-Write Static AI','i':'On-Write Static AI - Suspicious','j':'Reputation','k':'User-Defined Blocklist'}
    asset_mapping = {'a':'Desktop','b':'Laptop','c':'Other Server','d':'Virtual Machine'}
    os_mapping = {'a':'-','b':'Linux','c':'macOS','d':'Unknown','e':'Windows'}

    if category == 'Classification':
        value = classification_mapping[choice]
        return alerts['Classification'][value]
    elif category == 'Severity':
        value = severity_mapping[choice]
        return alerts['Severity'][value]
    elif category == 'Analyst Verdict':
        value = analyst_verdict_mapping[choice]
        return alerts['Analyst Verdict'][value]
    elif category == 'Mitigation Result':
        value = mitigation_mapping[choice]
        return alerts['Mitigation Result'][value]
    elif category == 'Analytics Category':
        value = analytics_mapping[choice]
        return alerts['Analytics Category'][value]
    elif category == 'Asset Subcategory':
        value = asset_mapping[choice]
        return alerts['Asset Subcategory'][value]
    elif category == 'Asset OS Type':
        value = os_mapping[choice]
        return alerts['Asset OS Type'][value]

# display info based on the user input 
def display():
    print("Welcome")
    yorn = " "
    while yorn != 'no':
        category,usr_choice = user_selection()
        count = alert_mappings(alerts_dict,category,usr_choice)
        percentage = (count/total_alerts) * 100
        print(f"{category} {usr_choice} Percentage: {percentage}")
        print("Want to view another?")
        yorn = input("> ")
        yorn = yorn.lower()

display()