package vecplan

func JavaStreamNames() []string {
	return []string{"functors", "transformer", "instantiatefactory", "prototypeclonefactory", "lazymap",
		"tiedmapentry", "defaultedmap", "dualbidimap", "transformedmap", "beancomparator",
		"transformingcomparator", "templatesimpl", "abstracttranslet", "translet",
		"annotationinvocationhandler", "invocationhandler", "jdkdynamicaopproxy", "advisedsupport",
		"hotswappabletargetsource", "targetsource", "objectfactorydelegating", "autowireutils",
		"jtatransactionmanager", "abstractplatformtransactionmanager", "usertransaction",
		"badattributevalueexpexception", "signedobject", "marshalledobject", "rmiconnector",
		"jmxserviceurl", "unicastref", "liveref", "remoteobject", "rowset", "jndi", "initialcontext",
		"javax.naming.", "c3p0", "mchange.v2", "poolbackeddatasource", "drivermanagerdatasource",
		"codehaus.groovy", "apache.groovy", "methodclosure", "convertedclosure", "expando", "bcel",
		"bsh.", "beanshell", "mozilla.javascript", "rhino", "javassist", "bytebuddy", "aspectj",
		"storeablecachingmap", "diskfileitem", "deferredfileoutputstream", "fileupload",
		"processbuilder", "java.lang.runtime", "eventlistenerlist", "undomanager", "uidefaults",
		"swinglazyvalue", "hibernate.engine", "hibernate.tuple", "typedvalue", "pojonode",
		"basejsonnode", "rome.", "syndfeed", "clojure.", "vaadin.", "wicket.", "myfaces.",
		"click.control", "jython", "python.core", "scala.sys.process", "ldap://", "ldaps://",
		"rmi://", "iiop://", "jdbc:"}
}

func CLRStreamNames() []string {
	return []string{"objectdataprovider", "typeconfusedelegate", "activitysurrogateselector", "windowsidentity",
		"claimsprincipal", "windowsprincipal", "sessionsecuritytoken", "formattingrunproperties",
		"textformattingrunproperties", " assemblyinstaller", "system.configuration.install",
		"diagnostics.process", "cmd.exe", "powershell", "expandedwrapper", "filesystemutils",
		"gettersettingspropertyvalue", "psobject", "system.management.automation", "losformatter",
		"binaryformatter", "soapformatter", "objectstateformatter", "roleprincipal", " tempdata",
		"system.data.dataset", "system.io.fileinfo", "crossappdomaindelegate", "system.design.parser"}
}

func RubyLoadNames() []string {
	return []string{"gem::installer", "gem::specfetcher", "gem::requirement", "gem::package",
		"gem::stubspecification", "gem::source", "deprecatedinstancevariableproxy",
		"activesupport::deprecation", "activesupport::broadcastlogger", "net::writeadapter",
		"net::bufferedio", "net::protocol", "webrick", "drb::", "open3", "kernel", "tempfile",
		":system", ":exec", ":eval", ":spawn", ":popen", "/bin/sh", "/bin/bash"}
}

func RubyLoadKeys() []string {
	return []string{"@command", "@method_id", "@delegate_dc_obj", "@socket", "@src"}
}
