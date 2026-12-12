// Harmless test rules for Vigil. Put any text file containing the marker below in Downloads and run a Quick scan.

rule Vigil_Test_Marker
{
    meta:
        description = "Harmless marker so you can test the YARA layer"
    strings:
        $m = "VIGIL-YARA-TEST-STRING"
    condition:
        $m
}

rule EICAR_Test_File
{
    meta:
        description = "Standard antivirus test file"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
    condition:
        filesize < 1KB and $eicar
}
