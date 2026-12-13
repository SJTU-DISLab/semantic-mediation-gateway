PROGRAM Main
VAR
    setpoint AT %MW0 : UINT;
    observed AT %MW1 : UINT;
    second_setpoint AT %MW2 : UINT;
    second_observed AT %MW3 : UINT;
    confirmation_setpoint AT %MW4 : UINT;
    confirmation_observed AT %MW5 : UINT;
    confirmation_second_setpoint AT %MW6 : UINT;
    confirmation_second_observed AT %MW7 : UINT;
    benchmark0 AT %MW76 : UINT;
    benchmark1 AT %MW77 : UINT;
    benchmark2 AT %MW78 : UINT;
    benchmark3 AT %MW79 : UINT;
    benchmark4 AT %MW80 : UINT;
    benchmark5 AT %MW81 : UINT;
    benchmark6 AT %MW82 : UINT;
    benchmark7 AT %MW83 : UINT;
    benchmark8 AT %MW84 : UINT;
    benchmark9 AT %MW85 : UINT;
    benchmark10 AT %MW86 : UINT;
    benchmark11 AT %MW87 : UINT;
    benchmark12 AT %MW88 : UINT;
    benchmark13 AT %MW89 : UINT;
    benchmark14 AT %MW90 : UINT;
    benchmark15 AT %MW91 : UINT;
    benchmark16 AT %MW92 : UINT;
    benchmark17 AT %MW93 : UINT;
    benchmark18 AT %MW94 : UINT;
    benchmark19 AT %MW95 : UINT;
    benchmark20 AT %MW96 : UINT;
    benchmark21 AT %MW97 : UINT;
    benchmark22 AT %MW98 : UINT;
    benchmark23 AT %MW99 : UINT;
    benchmark24 AT %MW100 : UINT;
    benchmark25 AT %MW101 : UINT;
    benchmark26 AT %MW102 : UINT;
    benchmark27 AT %MW103 : UINT;
    benchmark28 AT %MW104 : UINT;
    benchmark29 AT %MW105 : UINT;
    benchmark30 AT %MW106 : UINT;
    benchmark31 AT %MW107 : UINT;
END_VAR
observed := setpoint * 2;
second_observed := second_setpoint * 2;
confirmation_observed := confirmation_setpoint * 2;
confirmation_second_observed := confirmation_second_setpoint * 2;
END_PROGRAM

CONFIGURATION CONFIG0
    RESOURCE RES0 ON PLC
        TASK scan(INTERVAL := T#500ms, PRIORITY := 1);
        PROGRAM instance WITH scan : Main;
    END_RESOURCE
END_CONFIGURATION
