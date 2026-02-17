# import statements
import csv 

# load in csv data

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

with open(r"Project/alerts.csv","r") as csvfile:
    myfile = csv.DictReader(csvfile)
    for row in myfile:
        classification = row['Classification']
        if classification in alerts_dict['Classification']:
            alerts_dict['Classification'][classification] += 1
        else:
            alerts_dict['Classification'][classification] = 1

        severity = row['Severity']
        if severity in alerts_dict['Severity']:
            alerts_dict['Severity'][severity] += 1
        else:
            alerts_dict['Severity'][severity] = 1 

        analyst_verdict = row['Analyst Verdict']
        if analyst_verdict in alerts_dict['Analyst Verdict']:
            alerts_dict['Analyst Verdict'][analyst_verdict] += 1 
        else:
            alerts_dict['Analyst Verdict'][analyst_verdict] = 1 
        
        mitigation = row['Mitigation Result']
        if mitigation in alerts_dict['Mitigation Result']:
            alerts_dict['Mitigation Result'][mitigation] += 1
        else:
            alerts_dict['Mitigation Result'][mitigation] = 1
 
        analyst_category = row['Analytics Category']
        if analyst_category in alerts_dict['Analytics Category']:
            alerts_dict['Analytics Category'][analyst_category] += 1
        else:
            alerts_dict['Analytics Category'][analyst_category] = 1

        asset_sub_category = row['Asset Subcategory']
        if asset_sub_category in alerts_dict['Asset Subcategory']:
            alerts_dict['Asset Subcategory'][asset_sub_category] += 1
        else:
            alerts_dict['Asset Subcategory'][asset_sub_category] = 1

        os_type = row['Asset OS Type']  
        if os_type in alerts_dict['Asset OS Type']:
            alerts_dict['Asset OS Type'][os_type] += 1
        else:
            alerts_dict['Asset OS Type'][os_type] = 1 

# create fucntion asking user what thet want
def user_selection():
    while True:
        print("What would you like to view?")
        print("a) Classification b) Severity c) Analyst Verdict d) Mitigation Result e) Analytics Category f) Device Type g) OS Type")
        selec = input("> ")
        selec = selec.lower()
        if selec == 'a' or selec == 'b' or selec == 'c' or selec == 'd' or selec == 'e' or selec == 'f' or selec == 'g':
            while True:
                if selec == 'a':
                    while True:
                        print("Choose your Classification: a) Malware b) Ransomware c) Unknown d) Packed e) Cryptominer f) PUA g) Exploit h) Hacktool i) Spyware")
                        usr_input = input("> ")
                        usr_input = usr_input.lower()
                        if usr_input == 'a' or usr_input == 'b' or usr_input == 'c' or usr_input == 'd' or usr_input == 'e' or usr_input == 'f' or usr_input == 'g' or usr_input == 'h' or usr_input == 'i':
                            return 'Classification',usr_input
                        else:
                            print("Not an option")
                elif selec == 'b':
                    while True:
                        print("Choose your Severity  a) Critical b) High c) Medium d) Low")
                        usr_input = input("> ")
                        usr_input = usr_input.lower()
                        if usr_input == 'a' or usr_input == 'b' or usr_input == 'c' or usr_input == 'd':
                            return 'Severity',usr_input
                        else:
                            print("Not an option")
                elif selec == 'c':
                    while True:
                        print("Choose your verdict a) False Positive Benign b) False Positive, Suspicious c) False Positive System Error d) False Positive Undefined e) True Positive Benign f) True Positive, Suspicious g) True Positive Exploitation Tools h) True Positive Malware i) True Positive Phishing Attack j) True Positive PUA Adware k) True Positive Undefined l) Undefined")
                        usr_input = input("> ")
                        usr_input = usr_input.lower()
                        if usr_input == 'a' or usr_input == 'b' or usr_input == 'c' or usr_input == 'd' or usr_input == 'e' or usr_input == 'f' or usr_input == 'g' or usr_input == 'h' or usr_input == 'i' or usr_input == 'j' or usr_input == 'k' or usr_input == 'l':
                            return 'Analyst Verdict',usr_input
                        else:
                            print("Not an option")
                elif selec == 'd':
                     while True:
                        print("Choose your Mitigation Result  a) Benign b) Mitigated c) Unmitigated ")
                        usr_input = input("> ")
                        usr_input = usr_input.lower()
                        if usr_input == 'a' or usr_input == 'b' or usr_input == 'c':
                            return 'Mitigation Result',usr_input
                        else:
                            print("Not an option")
                elif selec == 'e':
                   while True:
                        print("Choose your Category a) Anti Exploitation / Fileless b) Behavioral AI c) Documents, Scripts d) Driver Blocking e) Intrusion Detection f) Lateral Movement g) Manual h) On-Write Static AI i) On-Write Static AI - Suspicious j) Reputation k) User-Defined Blocklist")
                        usr_input = input("> ")
                        usr_input = usr_input.lower()
                        if usr_input == 'a' or usr_input == 'b' or usr_input == 'c' or usr_input == 'd' or usr_input == 'e' or usr_input == 'f' or usr_input == 'g' or usr_input == 'h' or usr_input == 'i' or usr_input == 'j' or usr_input == 'k':
                            return 'Analytics Category',usr_input
                        else:
                            print("Not an option")
                elif selec == 'f':
                    while True:
                        print("Choose your Device Type  a) Desktop b) Laptop c) Other Server d) Virtual Machine")
                        usr_input = input("> ")
                        usr_input = usr_input.lower()
                        if usr_input == 'a' or usr_input == 'b' or usr_input == 'c' or usr_input == 'd':
                            return 'Asset Subcategory',usr_input
                        else:
                            print("Not an option")
                elif selec == 'g':
                   while True:
                        print("Choose your OS Type  a) - b) Linux c) macOS d) Unknown e) Windows")
                        usr_input = input("> ")
                        usr_input = usr_input.lower()
                        if usr_input == 'a' or usr_input == 'b' or usr_input == 'c' or usr_input == 'd' or usr_input == 'e':
                            return 'Asset OS Type',usr_input
                        else:
                            print("Not an option")
                else:
                    print("Not an option")
        else:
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